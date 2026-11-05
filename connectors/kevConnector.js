const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

async function fetchKEV() {
  const response = await fetch(KEV_URL, {
    headers: { 'User-Agent': 'proyecto-threat-intel' },
  });
  if (!response.ok) {
    throw new Error(`Error al consultar CISA KEV: ${response.status}`);
  }
  const data = await response.json();

  const normalized = data.vulnerabilities.map((v) => ({
    cve_id: v.cveID,
    kev_listed: true,
    kev_date_added: v.dateAdded,
    exploit_available: true,
    retrieved_at: new Date().toISOString(),
  }));

  // Más recientes primero
  normalized.sort((a, b) => b.kev_date_added.localeCompare(a.kev_date_added));
  return normalized;
}

if (require.main === module) {
  fetchKEV()
    .then((data) => {
      console.log(`Total en el catálogo: ${data.length}`);
      console.log('Los 3 más recientes:');
      console.log(JSON.stringify(data.slice(0, 3), null, 2));
    })
    .catch((err) => console.error(err));
}

module.exports = { fetchKEV };