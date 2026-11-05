const { pool } = require('./pool');
const { parseNessusReport, findLatestReport } = require('../connectors/nessusConnector');
const path = require('path');

const args = process.argv.slice(2);
const noClose = args.includes('--no-close'); // no cerrar hallazgos que el escaneo ya no ve
const fileArg = args.find((a) => !a.startsWith('--'));

// Como leer la version real de cada tecnologia en la evidencia de Nessus (la evidencia sale de plugins informativos tambien)
const VERSION_PROBES = [
  { tech: /redis/i, re: /redis_version:\s*([\d.]+)/i },
  { tech: /nginx/i, re: /nginx\/([\d.]+)/i },
  { tech: /nginx/i, plugin: 106375, re: /Version\s*:\s*([\d.]+)/i },
];

const severityOf = (s) =>
  s == null ? null : s >= 9 ? 'CRITICAL' : s >= 7 ? 'HIGH' : s >= 4 ? 'MEDIUM' : s > 0 ? 'LOW' : 'NONE';

const toDate = (s) => {
  const d = s ? new Date(s) : null;
  return d && !isNaN(d) ? d : null;
};

async function main() {
  const file = fileArg ? path.resolve(fileArg) : findLatestReport();
  if (!file) throw new Error('No hay reportes. Guarda el .html (o .txt) de Nessus en data/nessus/ o pasa la ruta.');
  const { scan, hosts } = parseNessusReport(file);
  if (!hosts.length) throw new Error('El reporte no tiene ningún equipo. Prueba con una copia en .txt (Ctrl+A, Ctrl+C del navegador).');

  const client = await pool.connect();
  const stats = { confirmados: 0, nuevos_nessus: 0, actualizados: 0, cerrados: 0, descartados: 0, info: 0 };
  const unmapped = [];
const warnings = [];
  const seen = new Set();
  const coveredAssets = new Set();
  const coverageByAsset = new Map();
  const observed = []; // versiones vistas por Nessus

  try {
    await client.query('BEGIN');

    const results = hosts.reduce((n, h) => n + h.findings.length, 0);
    const { rows: [run] } = await client.query(
      `INSERT INTO findings.nessus_scan (file_name, scan_start, scan_end, hosts, results)
       VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (file_name) DO UPDATE
         SET scan_start = EXCLUDED.scan_start, scan_end = EXCLUDED.scan_end,
             hosts = EXCLUDED.hosts, results = EXCLUDED.results, imported_at = now()
       RETURNING nessus_scan_id`,
      [scan.file, toDate(scan.start), toDate(scan.end), hosts.length, results]
    );

    for (const host of hosts) {
      // Mapeo de este equipo: filas de scan_target + (si no hay ninguna) el activo con esa IP
      const { rows: targets } = await client.query(
        `SELECT port, asset_id, ignore, coverage FROM findings.scan_target WHERE ip = $1::inet`, [host.ip]);
      const { rows: byIp } = await client.query(
        `SELECT asset_id FROM context.asset WHERE ip_address = $1::inet AND status = 'IN_USE'`, [host.ip]);
      const fallback = byIp.length === 1 ? { asset_id: byIp[0].asset_id, ignore: false, coverage: 'none' } : null;

      // Escaneo con credenciales exitoso: Nessus pudo revisar los paquetes del sistema (plugin 117887, y no el 117886)
      const credOk =
        host.findings.some((x) => x.plugin_id === 117887) && !host.findings.some((x) => x.plugin_id === 117886);
      let wantedOs = false;
      for (const t of targets) {
        if (!t.asset_id) continue;
        if (t.coverage === 'os') wantedOs = true;
        const eff = t.coverage === 'os' && credOk ? 'os' : 'none';
        if (coverageByAsset.get(t.asset_id) !== 'os') coverageByAsset.set(t.asset_id, eff);
      }
      if (fallback && !coverageByAsset.has(fallback.asset_id)) coverageByAsset.set(fallback.asset_id, 'none');
      if (wantedOs && !credOk) {
        warnings.push(`${host.ip}: se esperaba escaneo con credenciales pero el reporte no lo muestra; nada se marca como "Not detected".`);
      }

      for (const t of targets) if (t.asset_id) coveredAssets.add(t.asset_id);
      if (fallback) coveredAssets.add(fallback.asset_id);

      const resolve = (port) =>
        targets.find((t) => t.port === port && port != null) ||
        targets.find((t) => t.port === null) ||
        fallback;

      for (const f of host.findings) {
        // Versiones reales: se leen tambien de los plugins informativos
        if (f.evidence) {
          const vt = resolve(f.port);
          if (vt && !vt.ignore && vt.asset_id) {
            for (const p of VERSION_PROBES) {
              if (p.plugin && p.plugin !== f.plugin_id) continue;
              const m = f.evidence.match(p.re);
              if (m) observed.push({ asset_id: vt.asset_id, probe: p, version: m[1], from: f.name });
            }
          }
        }

        if (f.risk === 'None') { stats.info++; continue; } // informativos: no son hallazgos

        const target = resolve(f.port);
        if (!target) {
          unmapped.push({ ip: host.ip, puerto: f.port ?? '(equipo)', plugin: f.plugin_id, nombre: f.name.slice(0, 50) });
          continue;
        }
        if (target.ignore) { stats.descartados++; continue; }

        // Un hallazgo por CVE; sin CVE se usa un id propio NESSUS-<plugin>
        const ids = f.cves.length ? f.cves : [`NESSUS-${f.plugin_id}`];
        for (const cveId of ids) {
          let vulnId;
          const { rows: ex } = await client.query(
            `SELECT vulnerability_id FROM findings.vulnerability WHERE cve_id = $1`, [cveId]);
          if (ex.length) {
            vulnId = ex[0].vulnerability_id;
          } else {
            const { rows: [nv] } = await client.query(
              `INSERT INTO findings.vulnerability (cve_id, description, cvss_score, cvss_severity, source)
               VALUES ($1,$2,$3,$4,'Nessus') RETURNING vulnerability_id`,
              [cveId, [f.name, f.synopsis].filter(Boolean).join('. '), f.cvss, severityOf(f.cvss)]);
            vulnId = nv.vulnerability_id;
          }

          // EPSS del reporte solo si ese CVE no tenía inteligencia (no pisar KEV ni datos más completos)
          if (f.epss != null) {
            await client.query(
              `INSERT INTO findings.threat_intelligence (vulnerability_id, epss_score, kev_listed)
               SELECT $1, $2, false
               WHERE NOT EXISTS (SELECT 1 FROM findings.threat_intelligence WHERE vulnerability_id = $1)`,
              [vulnId, f.epss]);
          }

          const evidence = f.evidence || null;
          const { rows: cur } = await client.query(
            `SELECT finding_id, detected_by FROM findings.finding
             WHERE asset_id = $1 AND vulnerability_id = $2 AND (port IS NOT DISTINCT FROM $3 OR port IS NULL)
             ORDER BY (port IS NOT DISTINCT FROM $3) DESC, finding_id LIMIT 1`,
            [target.asset_id, vulnId, f.port]);

          if (cur.length) {
            const wasFeed = cur[0].detected_by === 'Feed';
            await client.query(
              `UPDATE findings.finding SET
                 detected_by = CASE WHEN detected_by = 'Feed' THEN 'Ambos' ELSE detected_by END,
                 port = COALESCE(port, $2),
                 status = CASE WHEN status IN ('Resolved','No longer applies') THEN 'Open' ELSE status END,
                 nessus_plugin_id = $3, nessus_risk = $4, nessus_seen_at = now(), nessus_scan_id = $5,
                 evidence = $6, solution = $7, last_seen_at = now()
               WHERE finding_id = $1`,
              [cur[0].finding_id, f.port, f.plugin_id, f.risk, run.nessus_scan_id, evidence, f.solution]);
            seen.add(cur[0].finding_id);
            wasFeed ? stats.confirmados++ : stats.actualizados++;
          } else {
            const { rows: [nf] } = await client.query(
              `INSERT INTO findings.finding
                 (asset_id, vulnerability_id, detected_by, port, status,
                  nessus_plugin_id, nessus_risk, nessus_seen_at, nessus_scan_id, evidence, solution)
               VALUES ($1,$2,'Nessus',$3,'Open',$4,$5,now(),$6,$7,$8) RETURNING finding_id`,
              [target.asset_id, vulnId, f.port, f.plugin_id, f.risk, run.nessus_scan_id, evidence, f.solution]);
            seen.add(nf.finding_id);
            stats.nuevos_nessus++;
          }
        }
      }
    }

    // Lo que un escaneo anterior encontró y este ya no ve, en los equipos que sí se escanearon
    if (!noClose && coveredAssets.size) {
      const ids = [...seen];
      const covered = [...coveredAssets];
      const res = await client.query(
        `UPDATE findings.finding SET status = 'Resolved', verification = 'Not detected', verification_at = now(),
           verification_note = 'Resuelto: el escaneo ya no lo detecta'
         WHERE asset_id = ANY($1::int[]) AND detected_by = 'Nessus' AND nessus_scan_id IS NOT NULL
           AND status IN ('Open','In progress') AND NOT (finding_id = ANY($2::bigint[]))`,
        [covered, ids]);
      stats.cerrados = res.rowCount;
      // Los que el feed seguía marcando vuelven a ser solo "Feed" (sin confirmar)
      await client.query(
        `UPDATE findings.finding SET detected_by = 'Feed'
         WHERE asset_id = ANY($1::int[]) AND detected_by = 'Ambos'
           AND NOT (finding_id = ANY($2::bigint[]))`,
        [covered, ids]);
    }

    // Verificacion: que dijo Nessus de cada hallazgo
    const seenIds = [...seen];
    await client.query(
      `UPDATE findings.finding SET verification = 'Confirmed', verification_at = now(),
         verification_note = 'Detectado por Nessus en ' || $2::text
       WHERE finding_id = ANY($1::bigint[])`, [seenIds, scan.file]);
    for (const [assetId, cov] of coverageByAsset) {
      const detectable = cov === 'os';
      await client.query(
        `UPDATE findings.finding SET verification = $2, verification_at = now(), verification_note = $3
         WHERE asset_id = $1 AND detected_by = 'Feed' AND status IN ('Open', 'In progress')
           AND NOT (finding_id = ANY($4::bigint[]))`,
        [assetId,
         detectable ? 'Not detected' : 'Not verifiable',
         detectable
           ? `Escaneo con credenciales (${scan.file}) revisó los paquetes del sistema y no lo detectó`
           : 'Nessus solo ve puertos y servicios de este activo; no puede confirmar ni descartar',
         seenIds]);
    }

    // Version confirmada: lo que Nessus vio coincide con el inventario
    const versionOk = new Map();
    for (const o of observed) {
      const { rows: [t] } = await client.query(
        `SELECT t.technology_id, t.name, t.version, a.name AS asset
         FROM context.asset a JOIN context.technology t ON t.technology_id = a.technology_id
         WHERE a.asset_id = $1`, [o.asset_id]);
      if (!t || !o.probe.tech.test(t.name)) continue;
      if (t.version === o.version) {
        versionOk.set(o.asset_id, `${t.name} ${t.version} (visto por Nessus: ${o.from})`);
        await client.query(`UPDATE context.technology SET version_source = 'Confirmado' WHERE technology_id = $1`, [t.technology_id]);
      } else {
        warnings.push(`${t.asset}: el inventario dice ${t.name} ${t.version} pero Nessus vio ${o.version}. Revisa el inventario.`);
      }
    }
    for (const [assetId, what] of versionOk) {
      await client.query(
        `UPDATE findings.finding SET verification = 'Version confirmed', verification_at = now(), verification_note = $2
         WHERE asset_id = $1 AND detected_by = 'Feed' AND status IN ('Open', 'In progress')
           AND verification = 'Not verifiable'`,
        [assetId, `Nessus confirmó la versión: ${what}. No hay chequeo propio para este CVE`]);
    }

    await client.query('COMMIT');

    console.log(`Reporte ${scan.file}: ${hosts.length} equipo(s), ${results} resultados (${stats.info} informativos omitidos)`);
    console.log(
      `Confirmados (feed + Nessus): ${stats.confirmados} | Solo Nessus nuevos: ${stats.nuevos_nessus} | ` +
      `Ya existentes: ${stats.actualizados} | Resueltos (ya no aparecen): ${stats.cerrados} | Descartados por regla: ${stats.descartados}`);

    for (const w of warnings) console.log(`AVISO: ${w}`);

    if (unmapped.length) {
      console.log('\nSin activo asignado (no se importaron). Agrega la IP/puerto a findings.scan_target:');
      console.table(unmapped);
    }

    const { rows: ver } = await client.query(
      `SELECT a.name AS activo,
              count(*) FILTER (WHERE f.verification = 'Confirmed')::int AS confirmados,
              count(*) FILTER (WHERE f.verification = 'Version confirmed')::int AS version_confirmada,
              count(*) FILTER (WHERE f.verification = 'Not detected')::int AS no_detectados,
              count(*) FILTER (WHERE f.verification = 'Not verifiable')::int AS no_verificables
       FROM findings.finding f JOIN context.asset a ON a.asset_id = f.asset_id
       WHERE f.status IN ('Open', 'In progress')
       GROUP BY a.name ORDER BY confirmados DESC, no_detectados DESC, a.name`);
    console.log('\nVerificación de los hallazgos abiertos:');
    console.table(ver);

    const { rows } = await client.query(
      `SELECT a.name AS activo, f.port AS puerto, v.cve_id, f.nessus_risk AS riesgo, f.detected_by AS detectado_por, f.status
       FROM findings.finding f
       JOIN context.asset a ON a.asset_id = f.asset_id
       JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id
       WHERE f.nessus_scan_id = $1
       ORDER BY a.name, f.port NULLS LAST`, [run.nessus_scan_id]);
    if (rows.length) console.table(rows);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(`Falló la importación: ${err.message}`);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

main().catch((e) => { console.error(e.message); process.exitCode = 1; });