// Revisión humana (SOC): explicar cómo llegó el analizador a un nivel, ver la cola de revisión y corregir.
//   node --env-file=.env db/reviewCli.js list                     (todos los hallazgos abiertos con su resumen)
//   node --env-file=.env db/reviewCli.js explain <finding_id>     (texto: por qué cambió; con --detalle agrega la tabla de factores)
//   node --env-file=.env db/reviewCli.js review <finding_id> agree|disagree ["comentario"] --user=<user_id>   (registra que revisaste el análisis)
//   node --env-file=.env db/reviewCli.js queue
//   node --env-file=.env db/reviewCli.js override <finding_id> <P1|P2|P3|P4> "motivo (mín. 10 caracteres)" --user=<user_id>
//   node --env-file=.env db/reviewCli.js revert <finding_id> ["motivo"] --user=<user_id>   (revoca la corrección: vuelve a mandar el analizador)
//   node --env-file=.env db/reviewCli.js log [finding_id]
const { pool } = require('./pool');

const flag = (n) => (process.argv.find((a) => a.startsWith(`--${n}=`)) || '').split('=')[1];
const args = process.argv.slice(2).filter((a) => !a.startsWith('--'));

async function explain(id) {
  const head = await pool.query(
    `SELECT ba.cve_id, ba.asset_name, ba.environment, ba.environment_level, n.narrative, n.review_hint
     FROM findings.v_risk_before_after ba JOIN findings.v_risk_narrative n ON n.finding_id = ba.finding_id
     WHERE ba.finding_id = $1`, [id]);
  if (!head.rowCount) throw new Error(`No existe el hallazgo ${id}`);
  const h = head.rows[0];
  console.log(`\nHallazgo ${id}: ${h.cve_id} en ${h.asset_name} (${h.environment}, importancia ${h.environment_level})\n`);
  console.log(h.narrative);
  const rv = await pool.query(`SELECT review_state, reviewed_by_name, reviewed_at, comment FROM findings.v_risk_review_status WHERE finding_id = $1`, [id]);
  const st = rv.rows[0];
  if (st) {
    console.log(`\nRevisión del SOC: ${st.review_state}` +
      (st.reviewed_by_name ? ` (${st.reviewed_by_name}, ${st.reviewed_at.toISOString().slice(0, 10)}${st.comment ? ': ' + st.comment : ''})` : ''));
  }
  console.log(`\n${h.review_hint}`);
  if (process.argv.includes('--detalle')) {
    const r = await pool.query(
      `SELECT section, factor, detail, points FROM findings.v_risk_explanation WHERE finding_id = $1 ORDER BY step_order, factor`, [id]);
    console.log('');
    console.table(r.rows.map((x) => ({ sección: x.section, factor: x.factor, detalle: x.detail, puntos: x.points ?? '' })));
  }
}

async function list() {
  const r = await pool.query(
    `SELECT ba.finding_id, ba.cve_id, ba.asset_name, ba.environment, n.final_level, n.summary, s.review_state
     FROM findings.v_risk_before_after ba JOIN findings.v_risk_narrative n ON n.finding_id = ba.finding_id
     JOIN findings.v_risk_review_status s ON s.finding_id = ba.finding_id
     WHERE ba.status IN ('Open', 'In progress') ORDER BY n.final_level, ba.finding_id`);
  if (!r.rowCount) return console.log('No hay hallazgos abiertos.');
  console.table(r.rows.map((x) => ({ hallazgo: x.finding_id, cve: x.cve_id, activo: x.asset_name, ambiente: x.environment, nivel: x.final_level, revisión: x.review_state, resumen: x.summary })));
}

async function review(id, verdict, comment, user) {
  if (!['agree', 'disagree'].includes(verdict)) throw new Error('Usa agree (de acuerdo) o disagree (en desacuerdo)');
  if (!user) throw new Error('Falta --user=<user_id> (quién revisa)');
  await pool.query(`INSERT INTO findings.risk_review (finding_id, reviewed_by, agrees, comment) VALUES ($1,$2,$3,$4)`,
    [id, Number(user), verdict === 'agree', comment || null]);
  console.log(`Hallazgo ${id}: revisión registrada (${verdict === 'agree' ? 'de acuerdo' : 'en desacuerdo'}).`);
}

async function queue() {
  const r = await pool.query(`SELECT reason, finding_id, cve_id, asset_name, environment, level, detail FROM findings.v_risk_review_queue ORDER BY reason, finding_id`);
  if (!r.rowCount) return console.log('Nada pendiente de revisión.');
  console.table(r.rows.map((x) => ({ motivo: x.reason, hallazgo: x.finding_id ?? '', cve: x.cve_id, activo: x.asset_name, ambiente: x.environment, nivel: x.level ?? '', detalle: x.detail })));
}

async function setOverride(id, level, reason, user, revoked = false) {
  if (!/^P[1-4]$/.test(level || '')) throw new Error('El nivel debe ser P1, P2, P3 o P4');
  if (!reason || reason.trim().length < 10) throw new Error('El motivo debe tener al menos 10 caracteres');
  if (!user) throw new Error('Falta --user=<user_id> (quién hace la corrección)');
  const cur = await pool.query(`SELECT COALESCE(residual_risk, calculated_risk) AS previous FROM findings.v_current_risk WHERE finding_id = $1`, [id]);
  if (!cur.rowCount) throw new Error(`El hallazgo ${id} no tiene riesgo calculado (corre calculateRisk.js)`);
  await pool.query(
    `INSERT INTO findings.risk_override (finding_id, previous_risk, new_risk, reason, overridden_by, revoked) VALUES ($1,$2,$3,$4,$5,$6)`,
    [id, cur.rows[0].previous, level, reason.trim(), Number(user), revoked]);
  console.log(revoked
    ? `Hallazgo ${id}: corrección revocada; vuelve a mandar el nivel del analizador (${level}).`
    : `Hallazgo ${id}: ${cur.rows[0].previous} -> ${level}. Quedó registrado quién, cuándo y por qué.`);
}

async function main() {
  const [cmd, a, b, c] = args;
  if (cmd === 'explain') await explain(Number(a));
  else if (cmd === 'list') await list();
  else if (cmd === 'queue') await queue();
  else if (cmd === 'review') await review(Number(a), b, c, flag('user'));
  else if (cmd === 'override') await setOverride(Number(a), b, c, flag('user'));
  else if (cmd === 'revert') {
    // revoca la corrección vigente: vuelve a mandar el nivel del analizador (el historial se conserva)
    const cur = await pool.query(`SELECT COALESCE(residual_risk, calculated_risk) AS lvl, override_risk FROM findings.v_current_risk WHERE finding_id = $1`, [Number(a)]);
    if (!cur.rowCount) throw new Error(`No existe el hallazgo ${a}`);
    if (!cur.rows[0].override_risk) throw new Error(`El hallazgo ${a} no tiene una corrección vigente`);
    await setOverride(Number(a), cur.rows[0].lvl, b || 'Se revoca la corrección y se vuelve al nivel del analizador', flag('user'), true);
  } else if (cmd === 'log') {
    const r = await pool.query(`SELECT * FROM findings.v_override_log ${a ? 'WHERE finding_id = $1' : ''} ORDER BY overridden_at DESC`, a ? [Number(a)] : []);
    console.table(r.rows.map((x) => ({ id: x.finding_id, cve: x.cve_id, activo: x.asset_name, de: x.previous_risk, a: x.new_risk, quién: x.overridden_by, cuándo: x.overridden_at.toISOString().slice(0, 16), motivo: x.reason, vigente: x.is_current && !x.revoked ? 'sí' : (x.revoked ? 'revocada' : '') })));
  } else console.log('Uso: list | explain <id> [--detalle] | review <id> agree|disagree ["comentario"] --user=<id> | queue | override <id> <P1-P4> "motivo" --user=<id> | revert <id> --user=<id> | log [id]');
}
main().catch((e) => { console.error('Error:', e.message); process.exitCode = 1; }).finally(() => pool.end());
