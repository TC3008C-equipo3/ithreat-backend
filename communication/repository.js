const { pool } = require('../db/pool');

async function getOpenFindings() {
  const { rows } = await pool.query(`
    SELECT
      f.finding_id,
      f.status,
      f.first_detected_at,

      v.cve_id,
      v.description,
      v.cvss_score,
      v.cvss_severity,

      a.asset_id,
      a.name AS asset_name,
      a.environment,
      a.criticality,

      cr.effective_risk,
      cr.sla_days,
      cr.sla_due_at,
      cr.days_open,
      cr.sla_overdue,

      owner.user_id AS owner_id,
      owner.name AS owner_name,
      owner.slack_id AS owner_slack_id,

      custodian.user_id AS custodian_id,
      custodian.name AS custodian_name,
      custodian.slack_id AS custodian_slack_id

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

    WHERE
      f.status IN ('Open', 'In progress')
      AND cr.effective_risk IS NOT NULL

    ORDER BY
      CASE cr.effective_risk
        WHEN 'P1' THEN 1
        WHEN 'P2' THEN 2
        WHEN 'P3' THEN 3
        WHEN 'P4' THEN 4
      END,
      cr.sla_due_at;
  `);

  return rows;
}

module.exports = {
  getOpenFindings,
};