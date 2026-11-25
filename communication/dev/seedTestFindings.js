const { pool } = require('../../db/pool');

const testCases = [
  {
    cve: 'CVE-2099-9001',
    assetId: 4,
    risk: 'P1',
    cvss: 9.8,
    severity: 'CRITICAL',
    daysOpen: 2,
    product: 9,
    label: 'Inaceptable',
    probability: 3,
    impact: 3,
  },
  {
    cve: 'CVE-2099-9002',
    assetId: 6,
    risk: 'P2',
    cvss: 8.8,
    severity: 'HIGH',
    daysOpen: 5,
    product: 6,
    label: 'Alto',
    probability: 3,
    impact: 2,
  },
  {
    cve: 'CVE-2099-9003',
    assetId: 9,
    risk: 'P3',
    cvss: 6.5,
    severity: 'MEDIUM',
    daysOpen: 10,
    product: 4,
    label: 'Medio',
    probability: 2,
    impact: 2,
  },
  {
    cve: 'CVE-2099-9004',
    assetId: 5,
    risk: 'P4',
    cvss: 3.7,
    severity: 'LOW',
    daysOpen: 20,
    product: 2,
    label: 'Bajo',
    probability: 2,
    impact: 1,
  },
];

async function main() {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    for (const test of testCases) {
      // 1. Crear vulnerabilidad de prueba
      const vulnResult = await client.query(
        `
        INSERT INTO findings.vulnerability (
          cve_id,
          description,
          cvss_score,
          cvss_severity,
          published_date,
          vuln_status,
          source
        )
        VALUES (
          $1,
          $2,
          $3,
          $4,
          now() - interval '30 days',
          'Analyzed',
          'TEST'
        )
        ON CONFLICT (cve_id)
        DO UPDATE SET
          description = EXCLUDED.description,
          cvss_score = EXCLUDED.cvss_score,
          cvss_severity = EXCLUDED.cvss_severity,
          updated_at = now()
        RETURNING vulnerability_id
        `,
        [
          test.cve,
          `Vulnerabilidad ficticia para probar AI_AGENT - ${test.risk}`,
          test.cvss,
          test.severity,
        ]
      );

      const vulnerabilityId = vulnResult.rows[0].vulnerability_id;

      // 2. Buscar si ya existe el finding
      const existing = await client.query(
        `
        SELECT finding_id
        FROM findings.finding
        WHERE asset_id = $1
          AND vulnerability_id = $2
          AND port IS NULL
        `,
        [test.assetId, vulnerabilityId]
      );

      let findingId;

      if (existing.rows.length > 0) {
        findingId = existing.rows[0].finding_id;

        await client.query(
          `
          UPDATE findings.finding
          SET
            status = 'Open',
            detected_by = 'Feed',
            first_detected_at =
              now() - ($2::int * interval '1 day'),
            last_seen_at = now()
          WHERE finding_id = $1
          `,
          [findingId, test.daysOpen]
        );
      } else {
        const findingResult = await client.query(
          `
          INSERT INTO findings.finding (
            asset_id,
            vulnerability_id,
            detected_by,
            first_detected_at,
            last_seen_at,
            status
          )
          VALUES (
            $1,
            $2,
            'Feed',
            now() - ($3::int * interval '1 day'),
            now(),
            'Open'
          )
          RETURNING finding_id
          `,
          [
            test.assetId,
            vulnerabilityId,
            test.daysOpen,
          ]
        );

        findingId = findingResult.rows[0].finding_id;
      }

      // Limpiar resultados previos SOLO de este finding de prueba
      await client.query(
        `
        DELETE FROM findings.risk_result
        WHERE finding_id = $1
        `,
        [findingId]
      );

      // 3. Insertar riesgo de prueba
      const breakdown = {
        model: 'communication-agent-test',
        product: test.product,
        label: test.label,
        probability: {
          level: test.probability,
        },
        impact: {
          level: test.impact,
        },
      };

      await client.query(
        `
        INSERT INTO findings.risk_result (
          finding_id,
          calculated_risk,
          score_breakdown
        )
        VALUES ($1, $2, $3::jsonb)
        `,
        [
          findingId,
          test.risk,
          JSON.stringify(breakdown),
        ]
      );
    }

    await client.query('COMMIT');

    const { rows } = await client.query(`
      SELECT
        f.finding_id,
        v.cve_id,
        a.name AS asset,
        cr.effective_risk,
        cr.sla_days,
        cr.sla_due_at,
        owner.name AS owner,
        custodian.name AS custodian
      FROM findings.finding f
      JOIN findings.vulnerability v
        ON v.vulnerability_id = f.vulnerability_id
      JOIN context.asset a
        ON a.asset_id = f.asset_id
      JOIN findings.v_current_risk cr
        ON cr.finding_id = f.finding_id
      LEFT JOIN context.app_user owner
        ON owner.user_id = a.owner_id
      LEFT JOIN context.app_user custodian
        ON custodian.user_id = a.custodian_id
      WHERE v.source = 'TEST'
      ORDER BY cr.effective_risk;
    `);

    console.table(rows);

  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Error creando findings de prueba:');
    console.error(error);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

main();