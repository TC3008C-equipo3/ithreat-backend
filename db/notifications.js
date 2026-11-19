const { pool } = require('./pool');

// Cola de avisos para el responsable de cada activo.
//
// Qué hace este módulo (y qué NO):
//   * Decide A QUIÉN se le debe avisar de QUÉ (vista findings.v_notification_candidates).
//   * Arma el contexto de cada hallazgo para la IA (vista findings.v_finding_context).
//   * Crea el mensaje en findings.notification con estado Pending. Si no se le da una función de IA,
//     usa una plantilla en palabras simples, así que funciona aunque la IA falle o aún no esté conectada.
//   * NO envía nada a Slack: quien envíe lee los Pending y marca el resultado con markSent / markFailed.
//
// Funciones:
//   candidates({ kind })            avisos que faltan por crear
//   getContexts(findingIds)         Map finding_id -> JSON de contexto (para el prompt de la IA)
//   queue({ kind, messageFn })      crea los avisos Pending. messageFn(context, candidate) puede devolver
//                                   un texto o { text, model } (la IA); si falla, se usa la plantilla.
//   pending({ limit })              avisos por enviar, con el slack_id del destinatario
//   markSent(id, info) / markFailed(id, error)
//   baseline()                      marca como Skipped lo que ya existe hoy, para no inundar de avisos la primera vez
//   templateMessage(context, candidate)
//
// Uso desde la terminal:
//   node --env-file=.env db/notifications.js candidates [--kind=Immediate|Digest]
//   node --env-file=.env db/notifications.js baseline
//   node --env-file=.env db/notifications.js queue [--kind=...]
//   node --env-file=.env db/notifications.js pending

const REASON_TITLE = {
  new_p1: ':rotating_light: *Atención inmediata: nuevo hallazgo P1*',
  new_p2: ':warning: *Nuevo hallazgo P2*',
  overdue: ':hourglass_flowing_sand: *Hallazgo con el plazo vencido*',
};

const pct = (x) => `${Math.round(Number(x) * 1000) / 10}%`;
const fmtDate = (d) => new Date(d).toLocaleDateString('es-MX', { day: '2-digit', month: '2-digit', year: 'numeric' });

// Primera oración de la descripción, para no mandar un párrafo entero
function shortText(s, max = 220) {
  const t = String(s || '').replace(/\s+/g, ' ').trim();
  if (!t) return 'No hay una descripción disponible.';
  const first = t.split(/(?<=[.!?])\s/)[0];
  const out = first.length > max ? `${first.slice(0, max - 1)}…` : first;
  return out;
}

// Mensaje en palabras simples, sin IA. Solo usa datos que ya están en la base.
function templateMessage(ctx, cand) {
  const a = ctx.asset;
  const v = ctx.vulnerability;
  const t = ctx.threat;
  const r = ctx.risk;
  const lines = [];
  lines.push(`${REASON_TITLE[cand.reason] || '*Aviso de seguridad*'}${cand.reason === 'overdue' ? ` (nivel ${r.level})` : ''}`);
  lines.push('');
  lines.push(`*Qué pasa:* ${v.cve} afecta a *${a.name}* (${a.technology}, ambiente ${a.environment}, criticidad ${a.criticality}). ${shortText(v.description)}`);

  const why = [];
  if (t.kev_listed) why.push('ya se está explotando en ataques reales (lista CISA KEV)');
  if (t.epss != null && Number(t.epss) >= 0.1) why.push(`tiene ${pct(t.epss)} de probabilidad de ser explotada (EPSS)`);
  if (a.internet_exposed) why.push('el activo se puede alcanzar desde internet');
  if (['Critical', 'High'].includes(a.criticality)) why.push(`el activo es de criticidad ${a.criticality}`);
  if (ctx.finding.verification === 'Confirmed') why.push('el escaneo de Nessus lo confirmó');
  if (why.length) lines.push(`*Por qué es ${r.level}:* ${why.join('; ')}.`);

  const rem = ctx.remediation;
  const todo = [];
  if (rem.fixed_in) todo.push(`Actualizar a la versión ${rem.fixed_in} o una posterior.`);
  if (rem.mitigation) todo.push(shortText(rem.mitigation, 260));
  if (rem.solution && !todo.length) todo.push(shortText(rem.solution, 260));
  if (!todo.length) todo.push('Revisar con el equipo de seguridad cómo resolverlo; todavía no hay una solución registrada.');
  lines.push(`*Qué hacer:* ${todo.join(' ')}`);
  const link = rem.vendor_advisory_url || (ctx.advisories[0] && ctx.advisories[0].link);
  if (link) lines.push(`*Más información:* ${link}`);

  if (r.overdue) {
    lines.push(`*Plazo:* venció el ${fmtDate(r.due_at)}; lleva ${r.days_open} días abierto.`);
  } else {
    const left = Math.ceil((new Date(r.due_at) - Date.now()) / 86400000);
    lines.push(`*Plazo:* ${r.sla_days} días para resolverlo; vence el ${fmtDate(r.due_at)} (${left} días restantes).`);
  }
  return lines.join('\n');
}

async function candidates({ kind } = {}) {
  const { rows } = await pool.query(
    `SELECT * FROM findings.v_notification_candidates WHERE ($1::text IS NULL OR kind = $1)
     ORDER BY kind, risk_level, finding_id, user_id`, [kind || null]);
  return rows;
}

async function getContexts(findingIds) {
  const ids = [...new Set(findingIds)];
  if (!ids.length) return new Map();
  const { rows } = await pool.query(
    'SELECT finding_id, context FROM findings.v_finding_context WHERE finding_id = ANY($1::bigint[])', [ids]);
  return new Map(rows.map((r) => [String(r.finding_id), r.context]));
}

const INSERT = `
  INSERT INTO findings.notification
    (finding_id, sent_to_user_id, channel, kind, reason, risk_level, batch_date, message, message_source, ai_model, status, error)
  VALUES ($1, $2, 'Slack', $3, $4, $5, $6, $7, $8, $9, $10, $11)
  ON CONFLICT DO NOTHING RETURNING notification_id`;

async function queue({ kind, messageFn } = {}) {
  const cands = await candidates({ kind });
  const contexts = await getContexts(cands.map((c) => c.finding_id));
  const stats = { creados: 0, con_ia: 0, con_plantilla: 0, ia_fallo: 0, repetidos: 0 };
  for (const c of cands) {
    const ctx = contexts.get(String(c.finding_id));
    if (!ctx) continue;
    let text = null;
    let source = 'Template';
    let model = null;
    let error = null;
    if (messageFn) {
      try {
        const out = await messageFn(ctx, c);
        text = typeof out === 'string' ? out : out && out.text;
        model = out && typeof out === 'object' ? out.model || null : null;
        if (text && text.trim()) source = 'AI';
        else text = null;
      } catch (err) {
        error = `La IA falló, se usó la plantilla: ${err.message}`.slice(0, 500);
        stats.ia_fallo++;
      }
    }
    if (!text) text = templateMessage(ctx, c);
    const { rowCount } = await pool.query(INSERT,
      [c.finding_id, c.user_id, c.kind, c.reason, c.risk_level, c.batch_date, text, source, model, 'Pending', error]);
    if (!rowCount) { stats.repetidos++; continue; }
    stats.creados++;
    source === 'AI' ? stats.con_ia++ : stats.con_plantilla++;
  }
  return stats;
}

async function pending({ limit = 50 } = {}) {
  const { rows } = await pool.query(
    `SELECT n.notification_id, n.finding_id, n.sent_to_user_id AS user_id, u.name AS user_name, u.slack_id,
            n.kind, n.reason, n.risk_level, n.batch_date, n.message, n.message_source, n.created_at
     FROM findings.notification n JOIN context.app_user u ON u.user_id = n.sent_to_user_id
     WHERE n.status = 'Pending' ORDER BY n.kind, n.risk_level, n.notification_id LIMIT $1`, [limit]);
  return rows;
}

async function markSent(id, info) {
  await pool.query(
    `UPDATE findings.notification SET status = 'Sent', sent_at = now(), delivery_status = $2, error = NULL
     WHERE notification_id = $1`, [id, info ? String(info).slice(0, 200) : 'ok']);
}

async function markFailed(id, error) {
  await pool.query(
    `UPDATE findings.notification SET status = 'Failed', error = $2 WHERE notification_id = $1`,
    [id, String(error || 'error desconocido').slice(0, 500)]);
}

// Primera vez: hoy ya hay decenas de P1/P2. Se registran como Skipped para que solo se avise de lo que cambie desde ahora.
async function baseline() {
  const cands = await candidates();
  let n = 0;
  for (const c of cands) {
    const { rowCount } = await pool.query(INSERT,
      [c.finding_id, c.user_id, c.kind, c.reason, c.risk_level, c.batch_date, null, null, null, 'Skipped', 'Línea base: ya existía al activar los avisos']);
    n += rowCount;
  }
  return n;
}

module.exports = { candidates, getContexts, queue, pending, markSent, markFailed, baseline, templateMessage };

if (require.main === module) {
  const [cmd, ...rest] = process.argv.slice(2);
  const flags = Object.fromEntries(rest.map((a) => a.replace(/^--/, '').split('=')).map(([k, v]) => [k, v ?? true]));
  (async () => {
    try {
      if (cmd === 'candidates') {
        const rows = await candidates({ kind: flags.kind });
        console.log(`${rows.length} aviso(s) por crear`);
        if (rows.length) console.table(rows.map((r) => ({ hallazgo: r.finding_id, para: r.user_name, rol: r.contact_role, slack: r.slack_id || '(falta)', tipo: r.kind, motivo: r.reason, nivel: r.risk_level, activo: r.asset_name, cve: r.cve_id })));
      } else if (cmd === 'baseline') {
        console.log(`Línea base: ${await baseline()} aviso(s) marcados como Skipped. Solo se avisará de lo que cambie desde ahora.`);
      } else if (cmd === 'queue') {
        console.table([await queue({ kind: flags.kind })]);
      } else if (cmd === 'pending') {
        const rows = await pending({ limit: Number(flags.limit) || 50 });
        console.log(`${rows.length} aviso(s) por enviar`);
        for (const r of rows) console.log(`\n--- #${r.notification_id} para ${r.user_name} (${r.slack_id || 'sin slack_id'}) [${r.kind}/${r.reason}/${r.risk_level}]\n${r.message}`);
      } else {
        console.error('Comandos: candidates, baseline, queue, pending');
        process.exitCode = 1;
      }
    } catch (err) {
      console.error(err.message);
      process.exitCode = 1;
    } finally {
      await pool.end();
    }
  })();
}
