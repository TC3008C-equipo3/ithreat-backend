const { pool } = require('../db/pool');

async function getCommunicationState(findingId) {
  const { rows } = await pool.query(
    `
    SELECT
      finding_id,
      last_seen_risk,
      last_immediate_risk,
      last_immediate_at,
      last_reported_at,
      last_daily_reported_at,
      last_weekly_newsflash_at,
      updated_at
    FROM findings.communication_state
    WHERE finding_id = $1
    `,
    [findingId]
  );

  return rows[0] || null;
}

async function updateLastSeenRisk(findingId, risk) {
  await pool.query(
    `
    INSERT INTO findings.communication_state (
      finding_id,
      last_seen_risk,
      updated_at
    )
    VALUES ($1, $2, now())

    ON CONFLICT (finding_id)
    DO UPDATE SET
      last_seen_risk = EXCLUDED.last_seen_risk,
      updated_at = now()
    `,
    [findingId, risk]
  );
}

async function markImmediateSent(findingId, risk) {
  await pool.query(
    `
    INSERT INTO findings.communication_state (
      finding_id,
      last_seen_risk,
      last_immediate_risk,
      last_immediate_at,
      updated_at
    )
    VALUES ($1, $2, $2, now(), now())

    ON CONFLICT (finding_id)
    DO UPDATE SET
      last_seen_risk = EXCLUDED.last_seen_risk,
      last_immediate_risk = EXCLUDED.last_immediate_risk,
      last_immediate_at = now(),
      updated_at = now()
    `,
    [findingId, risk]
  );
}

async function markDailyReported(findingId) {
  await pool.query(
    `
    INSERT INTO findings.communication_state (
      finding_id,
      last_daily_reported_at,
      updated_at
    )
    VALUES ($1, now(), now())

    ON CONFLICT (finding_id)
    DO UPDATE SET
      last_daily_reported_at = now(),
      updated_at = now()
    `,
    [findingId]
  );
}

async function markWeeklyNewsflashSent(findingId) {
  await pool.query(
    `
    INSERT INTO findings.communication_state (
      finding_id,
      last_weekly_newsflash_at,
      updated_at
    )
    VALUES ($1, now(), now())

    ON CONFLICT (finding_id)
    DO UPDATE SET
      last_weekly_newsflash_at = now(),
      updated_at = now()
    `,
    [findingId]
  );
}

// Compatibilidad con código anterior.
async function markReported(findingId) {
  await pool.query(
    `
    INSERT INTO findings.communication_state (
      finding_id,
      last_reported_at,
      updated_at
    )
    VALUES ($1, now(), now())

    ON CONFLICT (finding_id)
    DO UPDATE SET
      last_reported_at = now(),
      updated_at = now()
    `,
    [findingId]
  );
}

module.exports = {
  getCommunicationState,
  updateLastSeenRisk,
  markImmediateSent,
  markDailyReported,
  markWeeklyNewsflashSent,
  markReported,
};