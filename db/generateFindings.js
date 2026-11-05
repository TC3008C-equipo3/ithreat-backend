const { pool } = require('./pool');

// Con --include-review también entran las coincidencias por texto (sin revisar)
const includeReview = process.argv.includes('--include-review');

async function main() {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // Pares (activo, CVE) que hoy deben existir. El valor es un booleano interno, no entrada del usuario.
    const reviewFlag = includeReview ? 'true' : 'false';
    await client.query(`
      CREATE TEMP TABLE expected ON COMMIT DROP AS
      SELECT a.asset_id, tv.vulnerability_id
      FROM context.asset a
      JOIN findings.technology_vulnerability tv ON tv.technology_id = a.technology_id
      WHERE a.status = 'IN_USE'
        AND (${reviewFlag} OR tv.match_type <> 'description')
        AND (tv.applies_to_environment IS NULL OR tv.applies_to_environment = 'probable')`);

    const { rows: [skipped] } = await client.query(`
      SELECT
        count(*) FILTER (WHERE tv.match_type = 'description' AND NOT $1::boolean)::int AS por_revisar,
        count(*) FILTER (WHERE tv.applies_to_environment IS NOT NULL
                           AND tv.applies_to_environment <> 'probable')::int AS otra_plataforma
      FROM context.asset a
      JOIN findings.technology_vulnerability tv ON tv.technology_id = a.technology_id
      WHERE a.status = 'IN_USE'`, [includeReview]);

    // 1) Los que siguen aplicando: se marcan como vistos (y se reabren si estaban cerrados por "ya no aplica")
    const seen = await client.query(`
      UPDATE findings.finding f
      SET last_seen_at = now(),
          status = CASE WHEN f.status = 'No longer applies' THEN 'Open' ELSE f.status END,
          detected_by = CASE WHEN f.detected_by = 'Nessus' AND f.status IN ('Open', 'In progress')
                             THEN 'Ambos' ELSE f.detected_by END
      FROM expected e
      WHERE f.asset_id = e.asset_id AND f.vulnerability_id = e.vulnerability_id`);

    // 2) Los nuevos se crean abiertos
    const created = await client.query(`
      INSERT INTO findings.finding (asset_id, vulnerability_id, detected_by, status)
      SELECT e.asset_id, e.vulnerability_id, 'Feed', 'Open'
      FROM expected e
      WHERE NOT EXISTS (
        SELECT 1 FROM findings.finding f
        WHERE f.asset_id = e.asset_id AND f.vulnerability_id = e.vulnerability_id)`);

    // 3) Los que ya no corresponden (activo retirado, versión cambiada...) se cierran y se registra en la auditoría
    const closed = await client.query(`
      WITH closed AS (
        UPDATE findings.finding f
        SET status = 'No longer applies'
        WHERE f.status IN ('Open', 'In progress')
          AND f.detected_by = 'Feed'
          AND NOT EXISTS (
            SELECT 1 FROM expected e
            WHERE e.asset_id = f.asset_id AND e.vulnerability_id = f.vulnerability_id)
        RETURNING f.finding_id
      )
      INSERT INTO findings.audit_log (entity_type, entity_id, field_changed, old_value, new_value)
      SELECT 'finding', finding_id::text, 'status', 'Open/In progress', 'No longer applies' FROM closed`);

    // 4) Confirmados por Nessus que el feed ya no marca: se quedan como "Nessus"
    await client.query(`
      UPDATE findings.finding f SET detected_by = 'Nessus'
      WHERE f.detected_by = 'Ambos'
        AND NOT EXISTS (
          SELECT 1 FROM expected e
          WHERE e.asset_id = f.asset_id AND e.vulnerability_id = f.vulnerability_id)`);

    await client.query('COMMIT');

    console.log(`Hallazgos nuevos: ${created.rowCount} | siguen aplicando: ${seen.rowCount} | cerrados por "ya no aplica": ${closed.rowCount}`);
    console.log(`Fuera de los hallazgos: ${skipped.por_revisar} coincidencias por texto sin revisar (usa --include-review para incluirlas), ${skipped.otra_plataforma} que solo afectan a otra plataforma\n`);

    const { rows: byAsset } = await client.query(`
      SELECT a.name AS activo, a.criticality AS criticidad, count(*)::int AS hallazgos,
             count(*) FILTER (WHERE COALESCE(ti.kev_listed, false))::int AS en_kev,
             count(*) FILTER (WHERE v.cvss_score >= 9)::int AS cvss_9,
             count(*) FILTER (WHERE f.detected_by IN ('Nessus', 'Ambos'))::int AS con_nessus
      FROM findings.finding f
      JOIN context.asset a ON a.asset_id = f.asset_id
      JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id
      LEFT JOIN findings.v_latest_threat_intel ti ON ti.vulnerability_id = f.vulnerability_id
      WHERE f.status = 'Open'
      GROUP BY a.name, a.criticality
      ORDER BY en_kev DESC, hallazgos DESC`);
    console.table(byAsset);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(`Falló la generación de hallazgos: ${err.message}`);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

main();