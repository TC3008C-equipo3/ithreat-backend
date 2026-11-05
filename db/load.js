const fs = require('fs');
const path = require('path');
const { pool } = require('./pool');

const ROOT = path.join(__dirname, '..');
const RAW_DIR = path.join(ROOT, 'raw-data');
const DATA_DIR = path.join(ROOT, 'data');
const CVE_RE = /CVE-\d{4}-\d{4,}/g;

// ---------- lectura ----------
function readLatest(source) {
  const dir = path.join(RAW_DIR, source);
  if (!fs.existsSync(dir)) return [];
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
  for (let i = files.length - 1; i >= 0; i--) {
    const data = JSON.parse(fs.readFileSync(path.join(dir, files[i]), 'utf8'));
    if (Array.isArray(data) && data.length > 0) return data;
  }
  return [];
}

function readData(name) {
  const f = path.join(DATA_DIR, name);
  return fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : [];
}

// ---------- utilidades ----------
function toIso(v) {
  if (!v) return null;
  let s = String(v);
  if (/^\d{4}-\d{2}-\d{2}T[\d:.]+$/.test(s)) s += 'Z'; // NVD manda UTC sin la Z
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

const toDate = (v) => (v && /^\d{4}-\d{2}-\d{2}/.test(String(v)) ? String(v).slice(0, 10) : null);

// Une filas con la misma clave; los valores nulos no pisan a los que ya existen
function mergeBy(rows, keyFn) {
  const m = new Map();
  for (const r of rows) {
    const k = keyFn(r);
    const cur = m.get(k) || {};
    for (const [key, val] of Object.entries(r)) if (val !== null && val !== undefined) cur[key] = val;
    m.set(k, cur);
  }
  return [...m.values()];
}

function mergeTi(rows) {
  const m = new Map();
  for (const r of rows) {
    const cur = m.get(r.cve_id) || { cve_id: r.cve_id, epss_score: null, kev_listed: false, kev_date_added: null };
    cur.epss_score = r.epss_score ?? cur.epss_score;
    cur.kev_listed = cur.kev_listed || r.kev_listed;
    cur.kev_date_added = r.kev_date_added ?? cur.kev_date_added;
    m.set(r.cve_id, cur);
  }
  return [...m.values()];
}

// Los feeds de ALAS repiten algunos avisos con fechas distintas: se unen los CVEs y gana el más reciente
function mergeAdvisories(rows) {
  const m = new Map();
  for (const r of rows) {
    const k = `${r.source}|${r.advisory_code}`;
    const cur = m.get(k);
    if (!cur) {
      m.set(k, { ...r, cve_ids: [...new Set(r.cve_ids)] });
      continue;
    }
    const cves = [...new Set([...cur.cve_ids, ...r.cve_ids])];
    const newer = (r.updated_at || '') > (cur.updated_at || '');
    m.set(k, { ...(newer ? r : cur), cve_ids: cves });
  }
  return [...m.values()];
}

async function bulk(client, sql, rows, size = 2000) {
  for (let i = 0; i < rows.length; i += size) {
    await client.query(sql, [JSON.stringify(rows.slice(i, i + size))]);
  }
}

// ---------- 1. tecnologías ----------
// El seed solo "siembra": si una tecnología ya existe, se respeta lo que haya editado el SOC
async function loadTechnologies(client, seed) {
  const rows = seed.map((t, i) => ({
    code: t.technology_id || `TECH-${String(i + 1).padStart(3, '0')}`,
    name: t.name,
    version: String(t.version),
    vendor: t.vendor ?? null,
    category: t.category ?? null,
    os_name: t.os_name ?? null,
    os_version: t.os_version ?? null,
    cpe: t.cpe ?? null,
    cpe_products: t.cpe_products || [],
    cpe_names: t.cpe_names || [],
    keywords: t.keywords || [],
    mitigation_hint: t.mitigation_hint ?? null,
    advisory_template: t.advisory_template ?? null,
    version_source: /confirm/i.test(t.version_source || '') ? 'Confirmado' : 'Supuesto',
  }));

  await bulk(client, `
    INSERT INTO context.technology
      (code, name, version, vendor, category, os_name, os_version, cpe,
       cpe_products, cpe_names, keywords, mitigation_hint, advisory_template, version_source)
    SELECT x.code, x.name, x.version, x.vendor, x.category, x.os_name, x.os_version, x.cpe,
           ARRAY(SELECT jsonb_array_elements_text(x.cpe_products)),
           ARRAY(SELECT jsonb_array_elements_text(x.cpe_names)),
           ARRAY(SELECT jsonb_array_elements_text(x.keywords)),
           x.mitigation_hint, x.advisory_template, x.version_source
    FROM jsonb_to_recordset($1::jsonb) AS x(
      code text, name text, version text, vendor text, category text, os_name text, os_version text, cpe text,
      cpe_products jsonb, cpe_names jsonb, keywords jsonb,
      mitigation_hint text, advisory_template text, version_source text)
    ON CONFLICT DO NOTHING
  `, rows);

  // "Redis 7.2.0" -> TECH-00X, tomado de la base (así se enlazan las filas de knownVulns.js)
  const { rows: all } = await client.query('SELECT code, name, version FROM context.technology');
  return new Map(all.map((r) => [`${r.name} ${r.version}`, r.code]));
}

// ---------- 2. vulnerabilidades (Filtro 1 + knownVulns) ----------
async function loadVulnerabilities(client, techByLabel) {
  const filter1 = readData('filter1-results.json');
  const known = readData('known-vulns-by-tech.json');

  const vulns = [];
  const tis = [];
  const tvs = [];

  // Primero el Filtro 1; después knownVulns, que es más completo y pisa los campos que traiga
  for (const m of filter1) {
    vulns.push({
      cve_id: m.cve_id, description: m.description ?? null, cvss_score: m.cvss_score ?? null,
      cvss_severity: m.cvss_severity ?? null, published_date: null, vuln_status: m.vuln_status ?? null,
    });
    tis.push({ cve_id: m.cve_id, epss_score: m.epss_score ?? null, kev_listed: !!m.kev_listed, kev_date_added: toDate(m.kev_date_added) });
    tvs.push({
      tech_code: m.technology_id, cve_id: m.cve_id, match_type: m.match_type,
      needs_review: !!m.needs_review, evidence: m.evidence ?? null,
    });
  }

  for (const r of known) {
    const techCode = techByLabel.get(r.technology);
    if (!techCode) continue;
    vulns.push({
      cve_id: r.cve_id, description: r.description ?? null, cvss_score: r.cvss_score ?? null,
      cvss_severity: r.cvss_severity ?? null, published_date: toIso(r.published_date), vuln_status: r.vuln_status ?? null,
    });
    tis.push({ cve_id: r.cve_id, epss_score: r.epss_score ?? null, kev_listed: !!r.kev_listed, kev_date_added: null });
    tvs.push({
      tech_code: techCode, cve_id: r.cve_id, match_type: 'nvd_cpe_query', needs_review: false,
      evidence: r.fixed_in ? `corregido en ${r.fixed_in}` : 'versión afectada según NVD',
      platforms: r.platforms ?? null, applies_to_environment: r.applies_to_environment ?? null,
      fixed_in: r.fixed_in ?? null, mitigation: r.mitigation ?? null, vendor_advisory_url: r.vendor_advisory || r.reference || null,
    });
  }

  await bulk(client, `
    INSERT INTO findings.vulnerability AS v (cve_id, description, cvss_score, cvss_severity, published_date, vuln_status)
    SELECT x.cve_id, x.description, x.cvss_score, x.cvss_severity, x.published_date, x.vuln_status
    FROM jsonb_to_recordset($1::jsonb) AS x(
      cve_id text, description text, cvss_score numeric, cvss_severity text, published_date timestamptz, vuln_status text)
    ON CONFLICT (cve_id) DO UPDATE SET
      description = COALESCE(EXCLUDED.description, v.description),
      cvss_score = COALESCE(EXCLUDED.cvss_score, v.cvss_score),
      cvss_severity = COALESCE(EXCLUDED.cvss_severity, v.cvss_severity),
      published_date = COALESCE(EXCLUDED.published_date, v.published_date),
      vuln_status = COALESCE(EXCLUDED.vuln_status, v.vuln_status)
  `, mergeBy(vulns, (r) => r.cve_id));

  await bulk(client, `
    INSERT INTO findings.threat_intelligence AS ti (vulnerability_id, epss_score, kev_listed, kev_date_added)
    SELECT v.vulnerability_id, x.epss_score, x.kev_listed, x.kev_date_added
    FROM jsonb_to_recordset($1::jsonb) AS x(cve_id text, epss_score numeric, kev_listed boolean, kev_date_added date)
    JOIN findings.vulnerability v ON v.cve_id = x.cve_id
    ON CONFLICT (vulnerability_id, retrieved_on) DO UPDATE SET
      epss_score = COALESCE(EXCLUDED.epss_score, ti.epss_score),
      kev_listed = ti.kev_listed OR EXCLUDED.kev_listed,
      kev_date_added = COALESCE(EXCLUDED.kev_date_added, ti.kev_date_added),
      retrieved_at = now()
  `, mergeTi(tis));

  await bulk(client, `
    INSERT INTO findings.technology_vulnerability AS tv
      (technology_id, vulnerability_id, match_type, needs_review, evidence, platforms,
       applies_to_environment, fixed_in, mitigation, vendor_advisory_url)
    SELECT t.technology_id, v.vulnerability_id, x.match_type, COALESCE(x.needs_review, false), x.evidence, x.platforms,
           x.applies_to_environment, x.fixed_in, x.mitigation, x.vendor_advisory_url
    FROM jsonb_to_recordset($1::jsonb) AS x(
      tech_code text, cve_id text, match_type text, needs_review boolean, evidence text, platforms text,
      applies_to_environment text, fixed_in text, mitigation text, vendor_advisory_url text)
    JOIN context.technology t ON t.code = x.tech_code
    JOIN findings.vulnerability v ON v.cve_id = x.cve_id
    ON CONFLICT (technology_id, vulnerability_id) DO UPDATE SET
      match_type = EXCLUDED.match_type, needs_review = EXCLUDED.needs_review,
      evidence = COALESCE(EXCLUDED.evidence, tv.evidence), platforms = COALESCE(EXCLUDED.platforms, tv.platforms),
      applies_to_environment = COALESCE(EXCLUDED.applies_to_environment, tv.applies_to_environment),
      fixed_in = COALESCE(EXCLUDED.fixed_in, tv.fixed_in), mitigation = COALESCE(EXCLUDED.mitigation, tv.mitigation),
      vendor_advisory_url = COALESCE(EXCLUDED.vendor_advisory_url, tv.vendor_advisory_url)
  `, mergeBy(tvs, (r) => `${r.tech_code}|${r.cve_id}`));
}

// ---------- 3. noticias ----------
async function loadNews(client) {
  const articles = readLatest('rss');
  const rows = mergeBy(
    articles.filter((a) => a.link && a.title).map((a) => ({
      title: a.title,
      link: a.link,
      description: a.summary ?? a.description ?? null,
      source: a.source ?? null,
      published_at: toIso(a.published_at ?? a.published ?? a.pubDate ?? null),
    })),
    (r) => r.link
  );

  await bulk(client, `
    INSERT INTO findings.news_article AS n (title, link, description, source, published_at)
    SELECT x.title, x.link, x.description, x.source, x.published_at
    FROM jsonb_to_recordset($1::jsonb) AS x(title text, link text, description text, source text, published_at timestamptz)
    ON CONFLICT (link) DO UPDATE SET
      title = EXCLUDED.title, description = EXCLUDED.description, source = EXCLUDED.source,
      published_at = COALESCE(EXCLUDED.published_at, n.published_at), retrieved_at = now()
  `, rows);

  const pairs = [];
  for (const a of articles) {
    if (!a.link) continue;
    const ids = a.cve_ids && a.cve_ids.length ? a.cve_ids : `${a.title} ${a.summary || ''}`.match(CVE_RE) || [];
    for (const cve of new Set(ids)) pairs.push({ link: a.link, cve_id: cve });
  }
  await bulk(client, `
    INSERT INTO findings.news_article_cve (article_id, cve_id)
    SELECT n.article_id, x.cve_id
    FROM jsonb_to_recordset($1::jsonb) AS x(link text, cve_id text)
    JOIN findings.news_article n ON n.link = x.link
    ON CONFLICT DO NOTHING
  `, pairs, 20000);
}

// ---------- 4. avisos (ALAS + AWS Security Bulletins) ----------
async function loadAdvisories(client) {
  const alas = readLatest('alas').map((a) => ({
    source: 'ALAS', advisory_code: a.advisory_id, platform: a.platform ?? null, package: a.package ?? null,
    title: `${a.advisory_id}: ${a.package}`, severity: a.severity ?? null, relevance: null, no_action_phrase: null,
    impacted_versions: null, is_livepatch: !!a.is_livepatch,
    published_at: toIso(a.published_at), updated_at: toIso(a.updated_at || a.published_at),
    link: a.link ?? null, cve_ids: a.cve_ids || [],
  }));
  const bulletins = readLatest('aws-bulletins').map((b) => ({
    source: 'AWS_BULLETIN', advisory_code: b.bulletin_id, platform: null, package: null,
    title: b.title ?? null, severity: b.severity ?? null, relevance: b.relevance ?? null,
    no_action_phrase: b.no_action_phrase ?? null, impacted_versions: b.impacted_versions ?? null, is_livepatch: false,
    published_at: toIso(b.published_at), updated_at: toIso(b.published_at),
    link: b.link ?? null, cve_ids: b.cve_ids || [],
  }));

  const rows = mergeAdvisories([...alas, ...bulletins].filter((r) => r.advisory_code));

  await bulk(client, `
    INSERT INTO findings.advisory AS a
      (source, advisory_code, platform, package, title, severity, relevance, no_action_phrase,
       impacted_versions, is_livepatch, published_at, updated_at, link)
    SELECT x.source, x.advisory_code, x.platform, x.package, x.title, x.severity, x.relevance, x.no_action_phrase,
           x.impacted_versions, COALESCE(x.is_livepatch, false), x.published_at, x.updated_at, x.link
    FROM jsonb_to_recordset($1::jsonb) AS x(
      source text, advisory_code text, platform text, package text, title text, severity text, relevance text,
      no_action_phrase boolean, impacted_versions text, is_livepatch boolean,
      published_at timestamptz, updated_at timestamptz, link text)
    ON CONFLICT (source, advisory_code) DO UPDATE SET
      platform = EXCLUDED.platform, package = EXCLUDED.package, title = EXCLUDED.title, severity = EXCLUDED.severity,
      relevance = EXCLUDED.relevance, no_action_phrase = EXCLUDED.no_action_phrase,
      impacted_versions = EXCLUDED.impacted_versions, is_livepatch = EXCLUDED.is_livepatch,
      published_at = EXCLUDED.published_at, updated_at = EXCLUDED.updated_at, link = EXCLUDED.link,
      retrieved_at = now()
  `, rows);

  const pairs = rows.flatMap((r) => r.cve_ids.map((cve) => ({ source: r.source, code: r.advisory_code, cve })));
  await bulk(client, `
    INSERT INTO findings.advisory_cve (advisory_id, cve_id)
    SELECT a.advisory_id, x.cve
    FROM jsonb_to_recordset($1::jsonb) AS x(source text, code text, cve text)
    JOIN findings.advisory a ON a.source = x.source AND a.advisory_code = x.code
    ON CONFLICT DO NOTHING
  `, pairs, 20000);
}

// ---------- principal ----------
async function main() {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const seed = readData('technologies.seed.json');
    if (!seed.length) throw new Error('No se encontró data/technologies.seed.json');

    const techByLabel = await loadTechnologies(client, seed);
    await loadVulnerabilities(client, techByLabel);
    await loadNews(client);
    await loadAdvisories(client);

    await client.query('COMMIT');

    const { rows } = await client.query(`
      SELECT 'technology' AS tabla, count(*)::int AS filas FROM context.technology
      UNION ALL SELECT 'vulnerability', count(*)::int FROM findings.vulnerability
      UNION ALL SELECT 'threat_intelligence', count(*)::int FROM findings.threat_intelligence
      UNION ALL SELECT 'technology_vulnerability', count(*)::int FROM findings.technology_vulnerability
      UNION ALL SELECT 'news_article', count(*)::int FROM findings.news_article
      UNION ALL SELECT 'news_article_cve', count(*)::int FROM findings.news_article_cve
      UNION ALL SELECT 'advisory', count(*)::int FROM findings.advisory
      UNION ALL SELECT 'advisory_cve', count(*)::int FROM findings.advisory_cve
    `);
    console.table(rows);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error(`Falló la carga: ${err.message}`);
    if (err.code === 'ECONNREFUSED') console.error('¿Está corriendo la base de datos? Ejecuta: npm run db:up');
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

main();