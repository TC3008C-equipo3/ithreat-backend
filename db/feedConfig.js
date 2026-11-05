const { pool } = require('./pool');

async function loadFeeds() {
  const { rows } = await pool.query('SELECT * FROM findings.feed_source ORDER BY feed_source_id');
  return rows;
}

// Un feed toca correr si está activo y nunca corrió, o ya pasó su frecuencia desde el último intento
function isDue(feed, nowMs = Date.now()) {
  if (!feed.enabled) return false;
  if (!feed.last_run_at) return true;
  return nowMs - new Date(feed.last_run_at).getTime() >= feed.frequency_minutes * 60000;
}

// startedAt = inicio de la corrida; si salió bien se guarda como fin de la ventana para la siguiente
async function recordRun(feedIds, { status, error = null, count = null, success = false, startedAt = new Date() }) {
  await pool.query(
    `UPDATE findings.feed_source SET
       last_run_at = now(),
       last_success_at = CASE WHEN $2::boolean THEN $6::timestamptz ELSE last_success_at END,
       last_status = $3, last_error = $4, last_count = $5
     WHERE feed_source_id = ANY($1::int[])`,
    [feedIds, success, status, error, count, startedAt.toISOString()]
  );
}

module.exports = { loadFeeds, isDue, recordRun };