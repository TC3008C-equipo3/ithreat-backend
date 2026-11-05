// API pública de FIRST.org, sin necesidad de llave
const EPSS_BASE_URL = 'https://api.first.org/data/v1/epss';

async function fetchEPSS(cveIds = []) {
  if (cveIds.length === 0) {
    throw new Error('fetchEPSS necesita un arreglo de CVE IDs (ej. de los que ya trajo NVD/KEV)');
  }

  // La API acepta varios CVEs separados por coma en una sola llamada
  const batches = [];
  for (let i = 0; i < cveIds.length; i += 100) {
    batches.push(cveIds.slice(i, i + 100));
  }

  const results = [];
  for (const batch of batches) {
    const url = `${EPSS_BASE_URL}?cve=${batch.join(',')}`;
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`Error al consultar EPSS: ${response.status}`);
    }
    const data = await response.json();
    results.push(...(data.data || []));
  }

  const normalized = results.map(item => ({
    cve_id: item.cve,
    epss_score: parseFloat(item.epss),
    percentile: parseFloat(item.percentile),
    retrieved_at: new Date().toISOString(),
  }));

  console.log(`Se obtuvieron scores EPSS para ${normalized.length} CVEs`);
  return normalized;
}

if (require.main === module) {
  // Los 3 CVEs más recientes que vimos en KEV, más Log4Shell como referencia
  fetchEPSS(['CVE-2026-102764', 'CVE-2025-61624', 'CVE-2026-21589', 'CVE-2021-44228'])
    .then((d) => console.log(JSON.stringify(d, null, 2)))
    .catch((err) => console.error(err));
}

module.exports = { fetchEPSS };