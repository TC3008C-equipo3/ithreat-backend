// Trae de NVD los CVE de cada tecnología del inventario, sin importar de qué fecha sean.
// Sirve para las tecnologías que casi nunca salen en la ventana de pocas horas del NVD normal
// (Flink, Trino, Jenkins, Cisco ASA, Windows Server...). Devuelve filas con la misma forma que fetchNVD,
// así que el Filtro 1 las trata igual.
//
// Para cada producto (ej. "apache:flink") consulta NVD con la CPE "cpe:2.3:a:apache:flink:*:*:*:*:*:*:*:*"
// y recorre todas las páginas. Después el Filtro 1 revisa versión por versión si aplica a tu inventario.
//
// Requiere NVD_API_KEY en .env para ir rápido (sin llave espera 6.5 s entre páginas).
// Variables opcionales: NVD_BASE_URL (para pruebas), NVD_MAX_PER_PRODUCT (por defecto 15000).
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const PAGE_SIZE = 2000;

// (mismas reglas que connectors/nvdConnector.js)
function pickCvss(metrics = {}) {
  const order = [['cvssMetricV31', '3.1'], ['cvssMetricV40', '4.0'], ['cvssMetricV30', '3.0'], ['cvssMetricV2', '2.0']];
  for (const [key, version] of order) {
    const list = metrics[key];
    if (list && list.length) {
      const m = list.find((x) => x.type === 'Primary') || list[0];
      return { cvss_score: m.cvssData?.baseScore ?? null, cvss_severity: m.cvssData?.baseSeverity ?? m.baseSeverity ?? null, cvss_version: version };
    }
  }
  return { cvss_score: null, cvss_severity: null, cvss_version: null };
}
function extractCpes(configurations = []) {
  const found = [];
  for (const conf of configurations) for (const node of conf.nodes || []) for (const m of node.cpeMatch || []) {
    if (!m.vulnerable) continue;
    found.push({ criteria: m.criteria, versionStartIncluding: m.versionStartIncluding ?? null, versionStartExcluding: m.versionStartExcluding ?? null,
      versionEndIncluding: m.versionEndIncluding ?? null, versionEndExcluding: m.versionEndExcluding ?? null });
  }
  return found;
}

async function fetchPage(baseUrl, params, headers, attempt = 1) {
  const response = await fetch(`${baseUrl}?${params}`, { headers });
  if ([403, 429, 503].includes(response.status) && attempt <= 3) {
    await sleep(6000 * attempt);
    return fetchPage(baseUrl, params, headers, attempt + 1);
  }
  if (!response.ok) throw new Error(`NVD respondió ${response.status}`);
  return response.json();
}

// products: ['apache:flink', 'redhat:keycloak', ...]  ("proveedor:producto" de la CPE)
async function fetchNVDByProducts(products, { delayMs = null, maxPerProduct = Number(process.env.NVD_MAX_PER_PRODUCT || 15000) } = {}) {
  const baseUrl = process.env.NVD_BASE_URL || 'https://services.nvd.nist.gov/rest/json/cves/2.0';
  const headers = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
  const delay = delayMs ?? (process.env.NVD_API_KEY ? 700 : 6500);
  const byId = new Map();
  const summary = [];

  for (const product of [...new Set(products)]) {
    const [vendor, name] = product.split(':');
    if (!vendor || !name) { summary.push({ producto: product, cves: 0, nota: 'formato inválido (debe ser proveedor:producto)' }); continue; }
    const cpe = `cpe:2.3:a:${vendor}:${name}:*:*:*:*:*:*:*:*`;
    let startIndex = 0; let total = Infinity; let got = 0; let nota = '';
    try {
      while (startIndex < total) {
        const params = new URLSearchParams({ virtualMatchString: cpe, resultsPerPage: String(PAGE_SIZE), startIndex: String(startIndex) });
        const data = await fetchPage(baseUrl, params, headers);
        total = data.totalResults;
        // Protección: si NVD ignora el filtro devuelve cientos de miles de CVE; no los guardamos
        if (total > maxPerProduct) { nota = `se omitió: NVD devolvió ${total} (más de ${maxPerProduct}); revisa el nombre del producto`; got = 0; break; }
        if (!data.vulnerabilities || !data.vulnerabilities.length) break;
        for (const { cve } of data.vulnerabilities) {
          if (cve.vulnStatus === 'Rejected') continue;
          got++;
          if (byId.has(cve.id)) continue;
          byId.set(cve.id, {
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
    } catch (err) { nota = `error: ${err.message}`; }
    summary.push({ producto: product, cves: got, nota });
    await sleep(delay); // NVD limita las peticiones: una pausa entre productos
  }
  console.log('NVD por tecnología:');
  console.table(summary);
  return [...byId.values()];
}

module.exports = { fetchNVDByProducts };
