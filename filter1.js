const fs = require('fs');
const path = require('path');
const { fetchEPSS } = require('./connectors/epssConnector');

const RAW_DIR = path.join(__dirname, 'raw-data');
const DATA_DIR = path.join(__dirname, 'data');
const SEED_FILE = path.join(DATA_DIR, 'technologies.seed.json');
const OUT_FILE = path.join(DATA_DIR, 'filter1-results.json');

// Tecnologías: la base de datos es la fuente de verdad (el SOC las edita desde la app)
async function loadTechnologies() {
  try {
    const { pool } = require('./db/pool');
    const { rows } = await pool.query(`
      SELECT t.code AS technology_id, t.name, t.version, t.cpe_products, t.keywords,
             COALESCE(array_agg(DISTINCT a.name) FILTER (WHERE a.asset_id IS NOT NULL), '{}') AS used_by
      FROM context.technology t
      LEFT JOIN context.asset a ON a.technology_id = t.technology_id AND a.status = 'IN_USE'
      WHERE EXISTS (SELECT 1 FROM context.asset x WHERE x.technology_id = t.technology_id AND x.status = 'IN_USE')
         OR NOT EXISTS (SELECT 1 FROM context.asset)
      GROUP BY t.technology_id
      ORDER BY t.technology_id`);
    if (rows.length) return rows;
    console.warn('AVISO: la base no devolvió tecnologías; se usa technologies.seed.json');
  } catch (err) {
    console.warn(`AVISO: no se pudo leer la base (${err.message}); se usa technologies.seed.json`);
  }
  return JSON.parse(fs.readFileSync(SEED_FILE, 'utf8'));
}

// ---------- lectura de raw-data ----------
// Toma el archivo más reciente (con datos) de cada fuente
function readLatest(source) {
  const dir = path.join(RAW_DIR, source);
  if (!fs.existsSync(dir)) {
    console.log(`  ${source}: sin datos`);
    return [];
  }
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
  for (let i = files.length - 1; i >= 0; i--) {
    const data = JSON.parse(fs.readFileSync(path.join(dir, files[i]), 'utf8'));
    if (Array.isArray(data) && data.length > 0) {
      console.log(`  ${source}: ${files[i]} (${data.length} registros)`);
      return data;
    }
  }
  console.log(`  ${source}: sin datos`);
  return [];
}

// ---------- comparación de versiones ----------
function parseVersion(v) {
  return String(v)
    .replace(/\\/g, '')
    .split(/[.\-_+]/)
    .map((p) => (/^\d+$/.test(p) ? parseInt(p, 10) : p.toLowerCase()));
}

function compareVersions(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const x = pa[i] ?? 0;
    const y = pb[i] ?? 0;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x < y ? -1 : 1;
    return String(x) < String(y) ? -1 : 1;
  }
  return 0;
}

// ¿La versión de nuestra tecnología cae dentro de lo que NVD marca como vulnerable?
function isAffected(techVersion, entry) {
  const cpeVersion = entry.criteria.split(':')[5];

  // Versión exacta en el CPE
  if (cpeVersion && cpeVersion !== '*' && cpeVersion !== '-') {
    return compareVersions(techVersion, cpeVersion) === 0;
  }

  // Versión "*": se decide por los rangos
  const si = entry.versionStartIncluding;
  const se = entry.versionStartExcluding;
  const ei = entry.versionEndIncluding;
  const ee = entry.versionEndExcluding;
  if (si && compareVersions(techVersion, si) < 0) return false;
  if (se && compareVersions(techVersion, se) <= 0) return false;
  if (ei && compareVersions(techVersion, ei) > 0) return false;
  if (ee && compareVersions(techVersion, ee) >= 0) return false;
  return true; // sin límites = todas las versiones
}

function describeRange(entry) {
  const cpeVersion = entry.criteria.split(':')[5];
  if (cpeVersion && cpeVersion !== '*' && cpeVersion !== '-') {
    return `versión exacta ${cpeVersion}`;
  }
  const parts = [];
  if (entry.versionStartIncluding) parts.push(`>= ${entry.versionStartIncluding}`);
  if (entry.versionStartExcluding) parts.push(`> ${entry.versionStartExcluding}`);
  if (entry.versionEndIncluding) parts.push(`<= ${entry.versionEndIncluding}`);
  if (entry.versionEndExcluding) parts.push(`< ${entry.versionEndExcluding}`);
  return parts.length ? parts.join(' y ') : 'todas las versiones';
}

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// ---------- cruce CVE ↔ tecnología ----------
function matchTech(cve, tech) {
  const cpes = (cve.affected_cpes || []).map((e) =>
    typeof e === 'string' ? { criteria: e } : e
  );

  // Caso normal: NVD trae CPEs → comparación exacta por producto y versión
  if (cpes.length > 0) {
    for (const entry of cpes) {
      const p = entry.criteria.split(':');
      const key = `${p[3]}:${p[4]}`;
      if (!tech.cpe_products.includes(key)) continue;
      if (isAffected(tech.version, entry)) {
        return { match_type: 'cpe', evidence: describeRange(entry) };
      }
    }
    return null;
  }

  // Sin CPEs (ej. estado "Deferred"): respaldo por texto, marcado para revisión
  const text = cve.description || '';
  const hit = (tech.keywords || []).some((k) =>
    new RegExp(`\\b${escapeRegex(k)}\\b`, 'i').test(text)
  );
  if (hit) {
    return { match_type: 'description', evidence: 'NVD sin CPE; coincide por texto, requiere revisión' };
  }
  return null;
}

// ---------- avisos de proveedor por CVE (ALAS + AWS Security Bulletins) ----------
function buildAdvisoryMap(alas, bulletins) {
  const map = new Map();
  const add = (cveId, entry) => {
    if (!map.has(cveId)) map.set(cveId, []);
    map.get(cveId).push(entry);
  };

  for (const a of alas) {
    for (const id of a.cve_ids || []) {
      add(id, {
        source: 'ALAS',
        id: a.advisory_id,
        platform: a.platform,
        package: a.package,
        severity: a.severity,
        link: a.link,
      });
    }
  }
  for (const b of bulletins) {
    for (const id of b.cve_ids || []) {
      add(id, {
        source: 'AWS_BULLETIN',
        id: b.bulletin_id,
        relevance: b.relevance,
        no_action_phrase: b.no_action_phrase,
        link: b.link,
      });
    }
  }
  return map;
}

// ---------- Filtro 1 ----------
async function runFilter1() {
  console.log('Leyendo el archivo más reciente de cada fuente en raw-data/:');
  const techs = await loadTechnologies();
  const nvd = readLatest('nvd');
  const kev = readLatest('kev');
  const rss = readLatest('rss');
  const alas = readLatest('alas');
  const bulletins = readLatest('aws-bulletins');

  const kevMap = new Map(kev.map((k) => [k.cve_id, k]));
  const advisoryMap = buildAdvisoryMap(alas, bulletins);

  // CVE → noticias que lo mencionan
  const newsMap = new Map();
  for (const article of rss) {
    for (const id of article.cve_ids || []) {
      if (!newsMap.has(id)) newsMap.set(id, []);
      newsMap.get(id).push({ title: article.title, link: article.link, source: article.source });
    }
  }

  const matches = [];
  for (const cve of nvd) {
    for (const tech of techs) {
      const m = matchTech(cve, tech);
      if (!m) continue;
      matches.push({
        cve_id: cve.cve_id,
        technology_id: tech.technology_id,
        technology: `${tech.name} ${tech.version}`,
        used_by: tech.used_by,
        match_type: m.match_type,
        evidence: m.evidence,
        needs_review: m.match_type === 'description',
        cvss_score: cve.cvss_score,
        cvss_severity: cve.cvss_severity,
        vuln_status: cve.vuln_status,
        description: cve.description,
        kev_listed: kevMap.has(cve.cve_id),
        kev_date_added: kevMap.get(cve.cve_id)?.kev_date_added ?? null,
        epss_score: null,
        news: newsMap.get(cve.cve_id) || [],
        advisories: advisoryMap.get(cve.cve_id) || [], // informativo: parches/avisos del proveedor
        detected_by: 'Feed',
        signal: 'emergente', // 'confirmado' lo marcará Nessus más adelante
      });
    }
  }

  // EPSS solo para los CVEs que sí aplican a tu stack
  const ids = [...new Set(matches.map((m) => m.cve_id))];
  if (ids.length > 0) {
    try {
      const epss = await fetchEPSS(ids);
      const epssMap = new Map(epss.map((e) => [e.cve_id, e.epss_score]));
      matches.forEach((m) => { m.epss_score = epssMap.get(m.cve_id) ?? null; });
    } catch (err) {
      console.error(`EPSS falló: ${err.message}`);
    }
  }

  // Orden de revisión: KEV primero, luego EPSS, luego CVSS
  matches.sort(
    (a, b) =>
      (b.kev_listed - a.kev_listed) ||
      ((b.epss_score ?? -1) - (a.epss_score ?? -1)) ||
      ((b.cvss_score ?? -1) - (a.cvss_score ?? -1))
  );

  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(OUT_FILE, JSON.stringify(matches, null, 2));

  console.log('\n=== Resultado del Filtro 1 ===');
  console.log(`CVEs revisados de NVD:        ${nvd.length}`);
  console.log(`Coincidencias con tu stack:   ${matches.length} (${ids.length} CVEs únicos)`);
  console.log(`  por CPE y versión:          ${matches.filter((m) => m.match_type === 'cpe').length}`);
  console.log(`  por texto (revisar):        ${matches.filter((m) => m.needs_review).length}`);
  console.log(`  en CISA KEV:                ${matches.filter((m) => m.kev_listed).length}`);
  console.log(`  con aviso ALAS/AWS:         ${matches.filter((m) => m.advisories.length > 0).length}`);
  console.log(`Guardado en: ${OUT_FILE}\n`);

  if (matches.length > 0) {
    console.table(
      matches.slice(0, 15).map((m) => ({
        cve: m.cve_id,
        tecnologia: m.technology,
        tipo: m.match_type,
        kev: m.kev_listed,
        epss: m.epss_score,
        cvss: m.cvss_score,
        avisos: m.advisories.map((a) => a.id).join(' '),
        rango: m.evidence,
      }))
    );
  } else {
    console.log('Sin coincidencias en esta ventana (ver nota sobre la ventana de fechas).');
  }
  return matches;
}

if (require.main === module) {
  runFilter1()
    .catch((err) => console.error(err))
    .finally(() => { try { require('./db/pool').pool.end(); } catch {} });
}

module.exports = { runFilter1, matchTech, compareVersions };