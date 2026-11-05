const fs = require('fs');
const path = require('path');
const techs = require('./data/technologies.seed.json');
const { fetchEPSS } = require('./connectors/epssConnector');
const { compareVersions } = require('./filter1');

const PROFILE_FILE = path.join(__dirname, 'data', 'company-profile.json');
const profile = fs.existsSync(PROFILE_FILE)
  ? JSON.parse(fs.readFileSync(PROFILE_FILE, 'utf8'))
  : { excluded_platforms: [] };

const BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const OUT_JSON = path.join(__dirname, 'data', 'known-vulns-by-tech.json');
const OUT_CSV = path.join(__dirname, 'data', 'known-vulns-by-tech.csv');
const CACHE_FILE = path.join(__dirname, 'data', 'nvd-cpe-cache.json');
const REFRESH = process.argv.includes('--refresh');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- CVSS ----------
function pickCvss(metrics = {}) {
  for (const key of ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2']) {
    const list = metrics[key];
    if (list && list.length) {
      const m = list.find((x) => x.type === 'Primary') || list[0];
      return {
        score: m.cvssData?.baseScore ?? null,
        severity: m.cvssData?.baseSeverity ?? m.baseSeverity ?? null,
      };
    }
  }
  return { score: null, severity: null };
}

// ---------- Versión corregida ----------
function fixedIn(cve, productKeys, version) {
  const candidates = [];
  for (const conf of cve.configurations || []) {
    for (const node of conf.nodes || []) {
      for (const m of node.cpeMatch || []) {
        if (!m.vulnerable || !m.versionEndExcluding) continue;
        const p = m.criteria.split(':');
        if (!productKeys.includes(`${p[3]}:${p[4]}`)) continue;
        if (compareVersions(version, m.versionEndExcluding) < 0) candidates.push(m.versionEndExcluding);
      }
    }
  }
  candidates.sort(compareVersions);
  return candidates[0] || null;
}

// ---------- Plataforma afectada ----------
const OS_FAMILIES = [
  [/^cpe:2\.3:o:microsoft:windows/, 'windows'],
  [/^cpe:2\.3:o:(linux|canonical|debian|redhat|amazon|suse|opensuse|fedoraproject|oracle:linux):/, 'linux'],
  [/^cpe:2\.3:o:apple:/, 'apple'],
];

function detectPlatforms(cve) {
  const found = new Set();
  for (const conf of cve.configurations || []) {
    for (const node of conf.nodes || []) {
      for (const m of node.cpeMatch || []) {
        for (const [re, family] of OS_FAMILIES) if (re.test(m.criteria)) found.add(family);
      }
    }
  }
  if (found.size === 0) {
    const text = cve.descriptions?.find((d) => d.lang === 'en')?.value || '';
    if (/\bwindows\b/i.test(text)) found.add('windows');
    if (/\b(linux|unix|ubuntu|debian)\b/i.test(text)) found.add('linux');
    if (/\b(macos|mac os|ios|iphone|apple)\b/i.test(text)) found.add('apple');
  }
  return [...found];
}

// ---------- Mitigación ----------
function buildMitigation(r, tech) {
  const parts = [];
  if (r.kev_listed) parts.push('PRIORIDAD ALTA: explotación activa confirmada (CISA KEV).');
  if (r.fixed_in) {
    parts.push(`Actualizar ${tech.name} a la versión ${r.fixed_in} o superior.`);
  } else if (tech.mitigation_hint) {
    parts.push(tech.mitigation_hint);
  } else {
    parts.push(
      'NVD no indica versión corregida: consultar el aviso del proveedor (ver referencia) y aplicar controles compensatorios (restringir el acceso de red al servicio, segmentación y monitoreo).'
    );
  }
  if (r.applies_to_environment !== 'probable') {
    parts.push('Verificar aplicabilidad: el CVE parece afectar solo a una plataforma que no se usa en el entorno.');
  }
  return parts.join(' ');
}

// ---------- KEV ----------
function readKevIds() {
  const dir = path.join(__dirname, 'raw-data', 'kev');
  if (!fs.existsSync(dir)) return new Set();
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort().reverse();
  for (const f of files) {
    const data = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    if (Array.isArray(data) && data.length) return new Set(data.map((k) => k.cve_id));
  }
  return new Set();
}

// ---------- Consulta a NVD por CPE ----------
async function fetchByCpe(cpeName, headers, delay) {
  const items = [];
  let startIndex = 0;
  let total = Infinity;
  while (startIndex < total) {
    const url = `${BASE}?cpeName=${encodeURIComponent(cpeName)}&isVulnerable&resultsPerPage=2000&startIndex=${startIndex}`;
    let res = await fetch(url, { headers });
    for (let i = 1; i <= 3 && [403, 429, 503].includes(res.status); i++) {
      await sleep(6000 * i);
      res = await fetch(url, { headers });
    }
    if ([400, 404].includes(res.status)) return { missing: true, items: [] };
    if (!res.ok) throw new Error(`NVD respondió ${res.status}`);
    const data = await res.json();
    total = data.totalResults;
    items.push(...(data.vulnerabilities || []).map((v) => v.cve));
    startIndex += 2000;
    if (startIndex < total) await sleep(delay);
  }
  return { missing: false, items };
}

// CPEs a consultar para una tecnología
function cpeNamesFor(tech) {
  if (tech.cpe_names && tech.cpe_names.length) return tech.cpe_names;
  return tech.cpe_products.map((key) => {
    const [vendor, product] = key.split(':');
    return `cpe:2.3:a:${vendor}:${product}:${tech.version}:*:*:*:*:*:*:*`;
  });
}

async function main() {
  const headers = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
  const delay = process.env.NVD_API_KEY ? 700 : 6500;
  const kev = readKevIds();
  const excluded = profile.excluded_platforms || [];
  const cache = !REFRESH && fs.existsSync(CACHE_FILE) ? JSON.parse(fs.readFileSync(CACHE_FILE, 'utf8')) : {};
  const rows = [];

  for (const tech of techs) {
    const byId = new Map();
    for (const cpeName of cpeNamesFor(tech)) {
      try {
        let items;
        if (cache[cpeName]) {
          items = cache[cpeName];
        } else {
          const result = await fetchByCpe(cpeName, headers, delay);
          if (result.missing) {
            console.log(`${tech.name} ${tech.version}: ${cpeName} no existe como CPE exacto en NVD (revisa la versión)`);
          } else {
            cache[cpeName] = result.items;
          }
          items = result.items;
          await sleep(delay);
        }
        for (const cve of items) if (!byId.has(cve.id)) byId.set(cve.id, cve);
      } catch (e) {
        console.log(`${tech.name} (${cpeName}): error -> ${e.message}`);
      }
    }

    for (const cve of byId.values()) {
      if (cve.vulnStatus === 'Rejected') continue;
      const { score, severity } = pickCvss(cve.metrics);
      const platforms = detectPlatforms(cve);
      const onlyExcluded = platforms.length > 0 && platforms.every((p) => excluded.includes(p));

      const row = {
        cve_id: cve.id,
        technology: `${tech.name} ${tech.version}`,
        used_by: tech.used_by,
        cvss_score: score,
        cvss_severity: severity,
        epss_score: null,
        kev_listed: kev.has(cve.id),
        platforms: platforms.length ? platforms.join('/') : 'no especificada',
        applies_to_environment: onlyExcluded ? `revisar: solo afecta a ${platforms.join('/')}` : 'probable',
        fixed_in: fixedIn(cve, tech.cpe_products, tech.version),
        vuln_status: cve.vulnStatus,
        published_date: cve.published,
        reference: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
        vendor_advisory: tech.advisory_template ? tech.advisory_template.replace('{cve}', cve.id) : '',
        description: cve.descriptions?.find((d) => d.lang === 'en')?.value || '',
      };
      row.mitigation = buildMitigation(row, tech);
      rows.push(row);
    }
    console.log(`${tech.name} ${tech.version}: ${byId.size} CVEs`);
  }

  fs.mkdirSync(path.dirname(CACHE_FILE), { recursive: true });
  fs.writeFileSync(CACHE_FILE, JSON.stringify(cache));

  try {
    const epss = await fetchEPSS([...new Set(rows.map((r) => r.cve_id))]);
    const map = new Map(epss.map((e) => [e.cve_id, e.epss_score]));
    rows.forEach((r) => { r.epss_score = map.get(r.cve_id) ?? null; });
  } catch (e) {
    console.log(`EPSS falló: ${e.message}`);
  }

  rows.sort((a, b) => (b.cvss_score ?? -1) - (a.cvss_score ?? -1));

  fs.writeFileSync(OUT_JSON, JSON.stringify(rows, null, 2));

  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""').replace(/\s+/g, ' ')}"`;
  const header = 'cve_id,tecnologia,cvss,severidad,epss,kev,plataforma,aplica_al_entorno,corregido_en,mitigacion,aviso_proveedor,referencia,descripcion';
  const lines = rows.map((r) =>
    [r.cve_id, r.technology, r.cvss_score, r.cvss_severity, r.epss_score, r.kev_listed,
      r.platforms, r.applies_to_environment, r.fixed_in, r.mitigation, r.vendor_advisory, r.reference, r.description].map(esc).join(',')
  );
  fs.writeFileSync(OUT_CSV, '\uFEFF' + [header, ...lines].join('\n'));

  const resumen = {};
  for (const r of rows) {
    const t = (resumen[r.technology] ||= { total: 0, 'CVSS>=9': 0, KEV: 0, 'sin CVSS': 0, 'a revisar (plataforma)': 0 });
    t.total++;
    if ((r.cvss_score ?? 0) >= 9) t['CVSS>=9']++;
    if (r.kev_listed) t.KEV++;
    if (r.cvss_score === null) t['sin CVSS']++;
    if (r.applies_to_environment !== 'probable') t['a revisar (plataforma)']++;
  }
  console.log('\n=== CVEs conocidos por componente ===');
  console.table(resumen);
  console.log(`Guardado en ${OUT_JSON}\ny ${OUT_CSV} (ábrelo en Excel)`);
  console.table(rows.slice(0, 10).map((r) => ({
    cve: r.cve_id, tecnologia: r.technology, cvss: r.cvss_score, plataforma: r.platforms, aplica: r.applies_to_environment,
  })));
}

main().catch((e) => console.error(e));