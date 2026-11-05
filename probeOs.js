const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const headers = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
const delay = process.env.NVD_API_KEY ? 700 : 6500;

async function nvd(url) {
  let res = await fetch(url, { headers });
  for (let i = 1; i <= 3 && [403, 429, 503].includes(res.status); i++) {
    await sleep(6000 * i);
    res = await fetch(url, { headers });
  }
  if (!res.ok) throw new Error(`NVD respondió ${res.status}`);
  return res.json();
}

// Qué CPEs existen para ese patrón
async function discover(matchString) {
  const url = `https://services.nvd.nist.gov/rest/json/cpes/2.0?cpeMatchString=${encodeURIComponent(matchString)}&resultsPerPage=100`;
  const data = await nvd(url);
  await sleep(delay);
  return (data.products || [])
    .map((p) => p.cpe)
    .filter((c) => !c.deprecated)
    .map((c) => ({ cpeName: c.cpeName, title: c.titles?.find((t) => t.lang === 'en')?.title || '' }));
}

// Cuántos CVEs tiene un CPE exacto
async function countCves(cpeName) {
  const url = `https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=${encodeURIComponent(cpeName)}&isVulnerable&resultsPerPage=1`;
  const data = await nvd(url);
  await sleep(delay);
  return data.totalResults;
}

async function probe(label, matchString, maxCpes = 8) {
  console.log(`\n=== ${label} ===`);
  console.log(`Patrón: ${matchString}`);
  let cpes;
  try {
    cpes = await discover(matchString);
  } catch (e) {
    console.log(`No se pudo consultar: ${e.message}`);
    return;
  }
  console.log(`CPEs encontrados: ${cpes.length}`);
  if (cpes.length === 0) {
    console.log('NVD no tiene CPEs con ese patrón: no sirve como fuente para este componente.');
    return;
  }
  const rows = [];
  for (const c of cpes.slice(0, maxCpes)) {
    try {
      rows.push({ cpe: c.cpeName, titulo: c.title.slice(0, 50), cves: await countCves(c.cpeName) });
    } catch (e) {
      rows.push({ cpe: c.cpeName, titulo: c.title.slice(0, 50), cves: `error ${e.message}` });
    }
  }
  console.table(rows);
}

async function main() {
  await probe('Ubuntu 22.04', 'cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:*:*:*:*');
  await probe('Amazon (cualquier producto)', 'cpe:2.3:o:amazon:*:*:*:*:*:*:*:*:*');
}

main().catch((e) => console.error(e));