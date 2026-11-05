// Requiere NVD_API_KEY en tu .env (opcional, pero sube mucho el límite de peticiones)
const NVD_BASE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const PAGE_SIZE = 2000;
const MAX_RANGE_DAYS = 120; // límite de NVD por consulta
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// NVD espera formato ISO sin la "Z" final (se interpreta como UTC)
const toNvdDate = (d) => d.toISOString().replace('Z', '');

function pickCvss(metrics = {}) {
  const order = [
    ['cvssMetricV31', '3.1'],
    ['cvssMetricV40', '4.0'],
    ['cvssMetricV30', '3.0'],
    ['cvssMetricV2', '2.0'],
  ];
  for (const [key, version] of order) {
    const list = metrics[key];
    if (list && list.length) {
      const m = list.find((x) => x.type === 'Primary') || list[0];
      return {
        cvss_score: m.cvssData?.baseScore ?? null,
        cvss_severity: m.cvssData?.baseSeverity ?? m.baseSeverity ?? null,
        cvss_version: version,
      };
    }
  }
  // CVE recién publicado: NVD aún no lo analiza
  return { cvss_score: null, cvss_severity: null, cvss_version: null };
}

function extractCpes(configurations = []) {
  const found = [];
  for (const conf of configurations) {
    for (const node of conf.nodes || []) {
      for (const m of node.cpeMatch || []) {
        if (!m.vulnerable) continue;
        found.push({
          criteria: m.criteria,
          versionStartIncluding: m.versionStartIncluding ?? null,
          versionStartExcluding: m.versionStartExcluding ?? null,
          versionEndIncluding: m.versionEndIncluding ?? null,
          versionEndExcluding: m.versionEndExcluding ?? null,
        });
      }
    }
  }
  return found;
}

async function fetchPage(params, headers, attempt = 1) {
  const response = await fetch(`${NVD_BASE_URL}?${params}`, { headers });
  // NVD responde 403/429/503 cuando te pasas del límite: reintenta con espera
  if ([403, 429, 503].includes(response.status) && attempt <= 3) {
    await sleep(6000 * attempt);
    return fetchPage(params, headers, attempt + 1);
  }
  if (!response.ok) {
    throw new Error(`Error al consultar NVD: ${response.status}`);
  }
  return response.json();
}

async function fetchNVD({ hoursBack = 24, since = null } = {}) {
  const end = new Date();
  const start = since ? new Date(since) : new Date(end.getTime() - hoursBack * 3600 * 1000);

  const days = (end - start) / 86400000;
  if (days > MAX_RANGE_DAYS) {
    throw new Error(`NVD permite máximo ${MAX_RANGE_DAYS} días por consulta (pediste ${days.toFixed(1)})`);
  }

  const headers = {};
  if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;
  const delay = process.env.NVD_API_KEY ? 700 : 6500; // respeta el límite de NVD

  const results = [];
  let startIndex = 0;
  let total = Infinity;

  while (startIndex < total) {
    const params = new URLSearchParams({
      lastModStartDate: toNvdDate(start),
      lastModEndDate: toNvdDate(end),
      resultsPerPage: String(PAGE_SIZE),
      startIndex: String(startIndex),
    });

    const data = await fetchPage(params, headers);
    total = data.totalResults;
    if (!data.vulnerabilities || data.vulnerabilities.length === 0) break;

    for (const { cve } of data.vulnerabilities) {
      if (cve.vulnStatus === 'Rejected') continue; // CVEs descartados

      results.push({
        cve_id: cve.id,
        description: cve.descriptions?.find((d) => d.lang === 'en')?.value || '',
        ...pickCvss(cve.metrics),
        vuln_status: cve.vulnStatus,
        published_date: cve.published,
        last_modified: cve.lastModified,
        affected_cpes: extractCpes(cve.configurations),
        source: 'NVD',
        retrieved_at: new Date().toISOString(),
      });
    }

    startIndex += PAGE_SIZE;
    if (startIndex < total) await sleep(delay);
  }

  const pending = results.filter((r) => r.cvss_score === null).length;
  console.log(`Ventana (UTC): ${toNvdDate(start)} → ${toNvdDate(end)}`);
  console.log(`Se encontraron ${results.length} CVEs en NVD (${pending} sin CVSS todavía)`);
  return results;
}

if (require.main === module) {
  const hours = Number(process.argv[2]) || 24; // node connectors/nvdConnector.js 72
  fetchNVD({ hoursBack: hours })
    .then((d) => console.log(JSON.stringify(d.slice(0, 3), null, 2)))
    .catch((err) => console.error(err));
}

module.exports = { fetchNVD };