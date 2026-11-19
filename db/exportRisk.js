// Exporta a CSV los datos de "antes y después" para graficar en Python (pandas / matplotlib).
//   node --env-file=.env db/exportRisk.js            -> data/exports/*.csv
//   node --env-file=.env db/exportRisk.js --dir=ruta
const fs = require('fs');
const path = require('path');
const { pool } = require('./pool');

const dir = (process.argv.find((a) => a.startsWith('--dir=')) || '').split('=')[1] || path.join(__dirname, '..', 'data', 'exports');

const EXPORTS = {
  'risk_before_after': 'SELECT * FROM findings.v_risk_before_after ORDER BY finding_id',
  'risk_distribution': 'SELECT * FROM findings.v_risk_distribution ORDER BY stage_order, level',
  'risk_matrix': 'SELECT * FROM findings.v_risk_matrix ORDER BY before_level, after_level',
  'risk_history': 'SELECT * FROM findings.v_risk_history ORDER BY finding_id, calculated_at',
  'risk_trace': 'SELECT * FROM findings.v_risk_trace ORDER BY finding_id, step_order',
  'risk_drivers': 'SELECT * FROM findings.v_risk_drivers ORDER BY finding_id, effect, points',
  'risk_narrative': 'SELECT * FROM findings.v_risk_narrative ORDER BY finding_id',
  'risk_review_status': 'SELECT * FROM findings.v_risk_review_status ORDER BY finding_id',
  'risk_story': 'SELECT * FROM findings.v_risk_story ORDER BY finding_id',
  'risk_explanation': 'SELECT * FROM findings.v_risk_explanation ORDER BY finding_id, step_order',
  'risk_overrides': 'SELECT * FROM findings.v_override_log ORDER BY overridden_at',
  'risk_review_queue': 'SELECT * FROM findings.v_risk_review_queue',
  'risk_by_environment': `SELECT environment, environment_level, after_level AS level, count(*)::int AS findings
                          FROM findings.v_risk_before_after WHERE status IN ('Open','In progress')
                          GROUP BY 1,2,3 ORDER BY 1,3`,
};

const cell = (v) => {
  if (v === null || v === undefined) return '';
  const s = v instanceof Date ? v.toISOString() : typeof v === 'object' ? JSON.stringify(v) : String(v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

async function main() {
  fs.mkdirSync(dir, { recursive: true });
  for (const [name, sql] of Object.entries(EXPORTS)) {
    const { rows, fields } = await pool.query(sql);
    const lines = [fields.map((f) => f.name).join(','), ...rows.map((r) => fields.map((f) => cell(r[f.name])).join(','))];
    // BOM para que Excel abra bien los acentos
    fs.writeFileSync(path.join(dir, `${name}.csv`), '﻿' + lines.join('\n') + '\n', 'utf8');
    console.log(`  ${name}.csv  (${rows.length} filas)`);
  }
  console.log(`\nListo en ${dir}`);
}
main().catch((e) => { console.error('Error:', e.message); process.exitCode = 1; }).finally(() => pool.end());
