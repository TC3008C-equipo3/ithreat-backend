const { pool } = require('./pool');

// Análisis de riesgo de cada hallazgo abierto, con el método de la clase (ISO 31000 / NIST IR 8286):
//   riesgo = probabilidad (1 a 3) x impacto (1 a 3)  ->  1 Aceptable, 2 Bajo, 3-4 Medio, 6 Alto, 9 Inaceptable
//   y se traduce a P1 (lo más urgente) a P4 con la matriz de findings.risk_config.
// Calcula dos cosas: el riesgo INHERENTE (sin controles) y el RESIDUAL (después de los controles
// vinculados en findings.control_link). Un control solo reduce el riesgo si su calificación vigente es
// "Efectivo" (diseño eficaz + operación eficaz + evidencia vigente, ver v_control_rating).
// Los controles inefectivos o sin evaluar NO reducen nada, y el resultado explica por qué.
// El nivel que manda para el SLA y las alertas es el residual (o el override del SOC, si existe).
//
// Uso:
//   node db/calculateRisk.js              calcula y guarda
//   node db/calculateRisk.js --dry-run    calcula y muestra, sin guardar
//   node db/calculateRisk.js --explain=42 muestra el desglose del hallazgo 42 (no guarda)
//   node db/calculateRisk.js --top=20     cuántos hallazgos urgentes listar (por defecto 15)
const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const explainId = (args.find((a) => a.startsWith('--explain=')) || '').split('=')[1];
const top = Number((args.find((a) => a.startsWith('--top=')) || '').split('=')[1] || 15);

const LEVEL_NUM = { P1: 1, P2: 2, P3: 3, P4: 4 };
const NUM_LEVEL = { 1: 'P1', 2: 'P2', 3: 'P3', 4: 'P4' };
const PROB_NAME = { 1: 'Baja', 2: 'Media', 3: 'Alta' };
const IMPACT_NAME = { 1: 'Bajo', 2: 'Medio', 3: 'Alto' };
const PRODUCT_LABEL = { 1: 'Aceptable', 2: 'Bajo', 3: 'Medio', 4: 'Medio', 6: 'Alto', 9: 'Inaceptable' };

// Respaldo por si risk_config no trae algún campo (los mismos valores que 006_risk.sql)
const DEFAULTS = {
  probability: {
    kev: 4,
    epss: [{ min: 0.5, points: 3 }, { min: 0.1, points: 2 }, { min: 0.01, points: 1 }],
    internet_exposed: 2,
    cvss: [{ min: 9, points: 2 }, { min: 7, points: 1 }],
    age_open_days: [{ min: 180, points: 3 }, { min: 90, points: 2 }, { min: 30, points: 1 }],
    age_public_days: [{ min: 365, points: 1 }],
    verification: { Confirmed: 1, 'Version confirmed': 0.5, 'Not verifiable': 0 },
    not_detected_drop: 1,
    levels: { high: 5, medium: 2 },
  },
  impact: {
    criticality: { Critical: 3, High: 2, Medium: 1, Low: 0 },
    architecture: { Critical: 1, Support: 0, Analytics: 0 },
    environment: { PRD: 0, QAS: -1, DEV: -2 },
    cvss: [{ min: 9, points: 2 }, { min: 7, points: 1 }, { min: 4, points: 0 }, { min: 0, points: -1 }],
    levels: { high: 4, medium: 3 },
  },
  matrix: { 1: 'P4', 2: 'P4', 3: 'P3', 4: 'P3', 6: 'P2', 9: 'P1' },
  rules: { kev_prod_exposed_min: 'P1', kev_prod_min: 'P2', kev_any_min: 'P3', dev_max: 'P3' },
  sla_days: { P1: 7, P2: 30, P3: 90, P4: 180 },
  residual: { assessment_valid_days: 180, partial_reduction_levels: 0, max_reduction_levels: 2 },
  suggested_treatment: {
    P1: 'Mitigar de inmediato: corregir, aplicar un control compensatorio o suspender la exposición mientras se corrige',
    P2: 'Mitigar con plan y fecha: corregir o restringir la exposición',
    P3: 'Mitigar en la siguiente ventana de mantenimiento, o aceptar con justificación y aprobación',
    P4: 'Aceptar con seguimiento (documentado y aprobado) o corregir en el ciclo normal de parches',
  },
};

function mergeConfig(db) {
  const d = DEFAULTS;
  const c = { ...d, ...db };
  c.probability = { ...d.probability, ...(db.probability || {}) };
  c.impact = { ...d.impact, ...(db.impact || {}) };
  for (const k of ['verification', 'levels']) c.probability[k] = { ...d.probability[k], ...((db.probability || {})[k] || {}) };
  for (const k of ['criticality', 'architecture', 'environment', 'levels']) c.impact[k] = { ...d.impact[k], ...((db.impact || {})[k] || {}) };
  for (const k of ['matrix', 'rules', 'sla_days', 'suggested_treatment', 'residual']) c[k] = { ...d[k], ...(db[k] || {}) };
  return c;
}

// Puntos del primer tramo cuyo mínimo se alcanza (los tramos se revisan de mayor a menor)
function tier(value, tiers) {
  if (value === null || value === undefined || Number.isNaN(value)) return 0;
  const t = [...tiers].sort((a, b) => b.min - a.min).find((x) => value >= x.min);
  return t ? t.points : 0;
}

function daysBetween(from, to) {
  if (!from) return null;
  return Math.max(0, Math.floor((to - new Date(from)) / 86400000));
}

const round1 = (n) => Math.round(n * 10) / 10;

// Función pura: dado un hallazgo y el modelo, devuelve { risk, product, label, breakdown }
function computeRisk(f, cfg, now = new Date()) {
  const notes = [];
  const P = cfg.probability;
  const I = cfg.impact;

  // ---------- PROBABILIDAD (próximos 12 meses) ----------
  const epss = f.epss_score === null || f.epss_score === undefined ? null : Number(f.epss_score);
  const cvss = f.cvss_score === null || f.cvss_score === undefined ? null : Number(f.cvss_score);
  const daysOpen = daysBetween(f.first_detected_at, now);
  const daysPublic = daysBetween(f.published_date, now);

  // Probabilidad de explotación: KEV manda; si no, EPSS por tramos
  const exploitPts = f.kev ? P.kev : tier(epss, P.epss);
  if (f.kev) notes.push('Está en CISA KEV: ya se explota en ataques reales');
  // Exposición: un activo que se alcanza desde internet es más probable que se ataque
  const exposurePts = f.internet_exposed ? P.internet_exposed : 0;
  // Facilidad técnica: CVSS alto suele significar explotación sencilla y sin privilegios
  const cvssProbPts = tier(cvss, P.cvss);
  // Edad: cuántos días lleva abierta; más días de exposición, más probable que alguien la use
  const ageOpenPts = tier(daysOpen, P.age_open_days);
  if (ageOpenPts > 0) notes.push(`Lleva ${daysOpen} días abierta`);
  // Edad pública: cuánto tiempo lleva conocida (hay más herramientas y exploits)
  const agePublicPts = tier(daysPublic, P.age_public_days);
  if (agePublicPts > 0) notes.push(`El CVE se publicó hace ${daysPublic} días`);
  // Lo que dijo Nessus
  const verifPts = P.verification[f.verification] ?? 0;
  if (f.verification === 'Confirmed') notes.push('Nessus lo confirmó en el activo');

  const probPoints = exploitPts + exposurePts + cvssProbPts + ageOpenPts + agePublicPts + verifPts;
  const probByPoints = probPoints >= P.levels.high ? 3 : probPoints >= P.levels.medium ? 2 : 1;
  // Si Nessus pudo verlo (escaneo con credenciales) y no lo detectó, un control lo está cubriendo: baja de nivel
  let probLevel = probByPoints;
  if (f.verification === 'Not detected') {
    probLevel = Math.max(1, probByPoints - (P.not_detected_drop ?? 1));
    notes.push('Nessus pudo verlo (con credenciales) y no lo detectó: la probabilidad baja un nivel');
  }

  // ---------- IMPACTO (en el objetivo de negocio) ----------
  const critPts = I.criticality[f.criticality] ?? 0;
  const archPts = I.architecture[f.business_category] ?? 0;
  const envPts = I.environment[f.environment] ?? 0;
  const cvssImpPts = tier(cvss, I.cvss);
  const impPoints = critPts + archPts + envPts + cvssImpPts;
  const impLevel = impPoints >= I.levels.high ? 3 : impPoints >= I.levels.medium ? 2 : 1;

  // ---------- RIESGO = PROBABILIDAD x IMPACTO ----------
  const product = probLevel * impLevel;
  const matrixLevel = cfg.matrix[product] || 'P4';
  let level = LEVEL_NUM[matrixLevel];

  // Reglas: pisos (nunca bajar de) y techos (nunca subir de)
  const rules = cfg.rules;
  const floors = [];
  const caps = [];
  const prod = f.environment === 'PRD';
  // Si Nessus tenía forma de verlo y no lo vio, no se aplican pisos
  if (f.kev && f.verification !== 'Not detected') {
    const apply = (name, min) => {
      if (min && LEVEL_NUM[min] < level) { level = LEVEL_NUM[min]; floors.push(`${name}: mínimo ${min}`); }
    };
    if (prod && f.internet_exposed) apply('KEV en producción expuesta a internet', rules.kev_prod_exposed_min);
    if (prod) apply('KEV en producción', rules.kev_prod_min);
    apply('KEV', rules.kev_any_min);
  }
  if (f.environment === 'DEV' && rules.dev_max && LEVEL_NUM[rules.dev_max] > level) {
    level = LEVEL_NUM[rules.dev_max];
    caps.push(`Ambiente DEV: máximo ${rules.dev_max}`);
  }

  const risk = NUM_LEVEL[level];

  // ---------- RIESGO RESIDUAL (después de controles efectivos) ----------
  let residual = null;
  const links = f.controls || [];
  if (links.length) {
    const R = cfg.residual;
    const applied = [];
    const ignored = [];
    let redP = 0;
    let redI = 0;
    for (const c of links) {
      let levels = 0;
      if (c.rating === 'Efectivo') levels = c.reduction_levels;
      else if (c.partial_mitigation) levels = Math.min(c.reduction_levels, R.partial_reduction_levels);
      const item = {
        code: c.code, name: c.name, rating: c.rating, reduces: c.reduces, levels,
        reason: c.reason, justification: c.justification,
      };
      if (levels > 0) {
        applied.push(item);
        if (c.reduces === 'Probability' || c.reduces === 'Both') redP = Math.max(redP, levels);
        if (c.reduces === 'Impact' || c.reduces === 'Both') redI = Math.max(redI, levels);
      } else {
        ignored.push(item);
      }
    }
    redP = Math.min(redP, R.max_reduction_levels);
    redI = Math.min(redI, R.max_reduction_levels);
    const resProb = Math.max(1, probLevel - redP);
    const resImp = Math.max(1, impLevel - redI);
    const resProduct = resProb * resImp;
    let resNum = level;
    if (applied.length) {
      resNum = LEVEL_NUM[cfg.matrix[resProduct] || 'P4'];
      if (f.environment === 'DEV' && rules.dev_max && LEVEL_NUM[rules.dev_max] > resNum) resNum = LEVEL_NUM[rules.dev_max];
      // Los pisos de KEV son del inherente; el residual nunca es más urgente que el inherente
      resNum = Math.max(resNum, level);
    }
    const resLevel = NUM_LEVEL[resNum];
    residual = {
      level: resLevel,
      product: applied.length ? resProduct : product,
      label: PRODUCT_LABEL[applied.length ? resProduct : product],
      probability: resProb,
      impact: resImp,
      reduced_probability_levels: applied.length ? probLevel - resProb : 0,
      reduced_impact_levels: applied.length ? impLevel - resImp : 0,
      applied,
      ignored,
    };
  }
  // Para el SLA manda el residual si hay controles que sí aplican
  const effective = residual ? residual.level : risk;
  const slaDays = cfg.sla_days[effective];
  const overdue = daysOpen !== null && slaDays !== undefined && daysOpen > slaDays;

  return {
    risk,
    effective,
    product,
    label: PRODUCT_LABEL[product],
    breakdown: {
      model: 'v2',
      product,
      label: PRODUCT_LABEL[product],
      level_by_matrix: matrixLevel,
      probability: {
        level: probLevel,
        name: PROB_NAME[probLevel],
        points: round1(probPoints),
        level_by_points: probByPoints,
        factors: {
          exploitation: { kev: !!f.kev, epss, points: exploitPts },
          exposure: { internet_exposed: !!f.internet_exposed, points: exposurePts },
          cvss: { value: cvss, points: cvssProbPts },
          age_open: { days: daysOpen, points: ageOpenPts },
          age_public: { days: daysPublic, points: agePublicPts },
          verification: { value: f.verification, points: verifPts },
        },
      },
      impact: {
        level: impLevel,
        name: IMPACT_NAME[impLevel],
        points: round1(impPoints),
        factors: {
          criticality: { value: f.criticality, points: critPts },
          architecture: { value: f.business_category, points: archPts },
          environment: { value: f.environment, points: envPts },
          cvss: { value: cvss, points: cvssImpPts },
        },
      },
      floors,
      caps,
      residual,
      sla: { days: slaDays, days_open: daysOpen, overdue },
      suggested_treatment: cfg.suggested_treatment[effective],
      notes,
    },
  };
}

// Huella de un desglose: puntos de cada factor, reglas, controles y verificación.
// No incluye los días (cambian a diario); los puntos solo cambian al cruzar un tramo.
function signature(b) {
  if (!b) return null;
  // llaves ordenadas: la base de datos reordena las llaves del JSON
  const pts = (o) => Object.keys(o || {}).sort().map((k) => [k, o[k] && o[k].points]);
  return JSON.stringify([
    b.probability && b.probability.points, b.impact && b.impact.points,
    pts(b.probability && b.probability.factors), pts(b.impact && b.impact.factors),
    b.probability && b.probability.factors && b.probability.factors.verification && b.probability.factors.verification.value,
    b.floors || [], b.caps || [],
    ((b.residual && b.residual.applied) || []).map((c) => `${c.code}:${c.levels}`),
    ((b.residual && b.residual.ignored) || []).map((c) => c.code),
  ]);
}

async function main() {
  const client = await pool.connect();
  try {
    const { rows: cfgRows } = await client.query(`SELECT value FROM findings.risk_config WHERE key = 'model'`);
    if (!cfgRows.length) throw new Error("No existe la fila 'model' en findings.risk_config. Corre db/006_risk.sql primero.");
    const cfg = mergeConfig(cfgRows[0].value);
    const now = new Date();

    const { rows: findings } = await client.query(`
      SELECT f.finding_id, f.verification, f.detected_by, f.status, f.first_detected_at,
             a.name AS asset_name, a.criticality, a.internet_exposed, a.environment,
             ar.business_category,
             v.cve_id, v.cvss_score, v.published_date,
             ti.epss_score, COALESCE(ti.kev_listed, false) AS kev
      FROM findings.finding f
      JOIN context.asset a          ON a.asset_id = f.asset_id
      JOIN context.architecture ar  ON ar.architecture_id = a.architecture_id
      JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id
      LEFT JOIN findings.v_latest_threat_intel ti ON ti.vulnerability_id = v.vulnerability_id
      WHERE f.status IN ('Open', 'In progress')
      ORDER BY f.finding_id`);

    // Controles vinculados (directo al hallazgo o a todo el activo), con su calificación vigente
    const { rows: links } = await client.query(`
      SELECT f.finding_id, l.control_id, l.reduces, l.reduction_levels, l.justification,
             cr.code, cr.name, cr.rating, cr.reason, cr.partial_mitigation,
             (l.finding_id IS NOT NULL) AS direct
      FROM findings.finding f
      JOIN findings.control_link l ON l.finding_id = f.finding_id OR l.asset_id = f.asset_id
      JOIN findings.v_control_rating cr ON cr.control_id = l.control_id
      WHERE f.status IN ('Open', 'In progress')
      ORDER BY f.finding_id, direct DESC, l.control_id`);
    const byFinding = new Map();
    for (const l of links) {
      const arr = byFinding.get(String(l.finding_id)) || [];
      // Si el mismo control está vinculado al hallazgo y al activo, gana el vínculo directo
      if (!arr.some((x) => x.control_id === l.control_id)) arr.push(l);
      byFinding.set(String(l.finding_id), arr);
    }
    findings.forEach((f) => { f.controls = byFinding.get(String(f.finding_id)) || []; });

    if (explainId) {
      const f = findings.find((x) => String(x.finding_id) === String(explainId));
      if (!f) throw new Error(`El hallazgo ${explainId} no existe o no está abierto`);
      const r = computeRisk(f, cfg, now);
      console.log(`Hallazgo ${f.finding_id}: ${f.cve_id} en ${f.asset_name} -> inherente ${r.risk} (${r.label}, ` +
        `probabilidad ${r.breakdown.probability.level} x impacto ${r.breakdown.impact.level} = ${r.product})`);
      const res = r.breakdown.residual;
      if (res) {
        console.log(`Residual: ${res.level} (${res.label}, probabilidad ${res.probability} x impacto ${res.impact} = ${res.product})`);
        res.applied.forEach((c) => console.log(`  + ${c.code} ${c.name}: baja ${c.levels} nivel(es) de ${c.reduces}`));
        res.ignored.forEach((c) => console.log(`  - ${c.code} ${c.name}: no reduce (${c.rating}: ${c.reason})`));
      }
      console.log(JSON.stringify(r.breakdown, null, 2));
      return;
    }

    const { rows: latest } = await client.query(`
      SELECT DISTINCT ON (finding_id) finding_id, calculated_risk,
             (score_breakdown ->> 'product')::int AS product,
             (score_breakdown -> 'probability' ->> 'level')::int AS prob,
             (score_breakdown -> 'impact' ->> 'level')::int AS impact,
             score_breakdown -> 'residual' ->> 'level' AS residual,
             score_breakdown AS breakdown
      FROM findings.risk_result ORDER BY finding_id, calculated_at DESC, risk_result_id DESC`);
    const prev = new Map(latest.map((r) => [String(r.finding_id), r]));

    const results = findings.map((f) => ({ f, r: computeRisk(f, cfg, now) }));
    // Solo se guarda una fila nueva cuando algo cambió (el historial no se llena de repeticiones)
    const changed = results.filter(({ f, r }) => {
      const p = prev.get(String(f.finding_id));
      return !p || p.calculated_risk !== r.risk || p.product !== r.product
        || p.prob !== r.breakdown.probability.level || p.impact !== r.breakdown.impact.level
        || (p.residual || null) !== (r.breakdown.residual ? r.breakdown.residual.level : null)
        // Aunque el nivel sea el mismo, si cambió un factor hay que guardar el desglose nuevo
        // (si no, la explicación que ve el SOC quedaría desactualizada)
        || signature(p.breakdown) !== signature(r.breakdown);
    });
    const movedLevel = changed.filter(({ f, r }) => {
      const p = prev.get(String(f.finding_id));
      return p && (p.residual || p.calculated_risk) !== r.effective;
    }).length;

    if (!dryRun && changed.length) {
      await client.query('BEGIN');
      await client.query(
        `INSERT INTO findings.risk_result (finding_id, calculated_risk, score_breakdown)
         SELECT (e ->> 'finding_id')::bigint, e ->> 'risk', e -> 'breakdown'
         FROM jsonb_array_elements($1::jsonb) e`,
        [JSON.stringify(changed.map(({ f, r }) => ({ finding_id: f.finding_id, risk: r.risk, breakdown: r.breakdown })))]);
      await client.query('COMMIT');
    }

    console.log(`${dryRun ? '[SIN GUARDAR] ' : ''}Hallazgos abiertos evaluados: ${results.length} | ` +
      `con resultado nuevo: ${changed.length} (cambiaron de nivel: ${movedLevel}) | sin cambios: ${results.length - changed.length}`);
    const overdueCount = results.filter(({ r }) => r.breakdown.sla.overdue).length;
    console.log(`Fuera de plazo (SLA vencido): ${overdueCount}\n`);

    // Resumen por nivel: inherente (sin controles) contra efectivo (con controles)
    const inh = { tipo: 'inherente', P1: 0, P2: 0, P3: 0, P4: 0 };
    const eff = { tipo: 'residual (con controles)', P1: 0, P2: 0, P3: 0, P4: 0 };
    results.forEach(({ r }) => { inh[r.risk] += 1; eff[r.effective] += 1; });
    console.table([inh, eff]);
    const withControls = results.filter(({ r }) => r.breakdown.residual && r.breakdown.residual.applied.length).length;
    const noEffect = results.filter(({ r }) => r.breakdown.residual && !r.breakdown.residual.applied.length).length;
    console.log(`Hallazgos con controles que sí reducen el riesgo: ${withControls} | con controles vinculados que no cuentan (inefectivos o sin evaluar): ${noEffect}\n`);

    // Resumen por activo
    const byAsset = new Map();
    results.forEach(({ f, r }) => {
      const row = byAsset.get(f.asset_name) || { activo: f.asset_name, criticidad: f.criticality, P1: 0, P2: 0, P3: 0, P4: 0, vencidos: 0 };
      row[r.effective] += 1;
      if (r.breakdown.sla.overdue) row.vencidos += 1;
      byAsset.set(f.asset_name, row);
    });
    console.table([...byAsset.values()].sort((a, b) => b.P1 - a.P1 || b.P2 - a.P2 || b.P3 - a.P3));

    // Lo más urgente: primero por nivel, luego por producto, luego por antigüedad
    const urgent = [...results]
      .sort((a, b) => LEVEL_NUM[a.r.effective] - LEVEL_NUM[b.r.effective] || b.r.product - a.r.product
        || (b.r.breakdown.sla.days_open || 0) - (a.r.breakdown.sla.days_open || 0))
      .slice(0, top)
      .map(({ f, r }) => ({
        finding: f.finding_id, nivel: r.effective, inherente: r.risk, riesgo: r.label,
        'prob x imp': `${r.breakdown.probability.level} x ${r.breakdown.impact.level}`,
        cve: f.cve_id, activo: f.asset_name,
        cvss: f.cvss_score === null ? '' : Number(f.cvss_score), kev: f.kev ? 'sí' : '',
        'días abierta': r.breakdown.sla.days_open, vencida: r.breakdown.sla.overdue ? 'sí' : '',
        nessus: f.verification,
      }));
    console.log(`Los ${urgent.length} más urgentes:`);
    console.table(urgent);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(`Falló el cálculo de riesgo: ${err.message}`);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

if (require.main === module) main();
module.exports = { computeRisk, mergeConfig, DEFAULTS };
