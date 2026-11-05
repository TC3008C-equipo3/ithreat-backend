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

async function main() {
  const url = `https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=${encodeURIComponent('amazon linux')}&resultsPerPage=100`;
  const data = await nvd(url);
  const cpes = (data.products || []).map((p) => p.cpe).filter((c) => !c.deprecated);
  console.log(`CPEs que mencionan "amazon linux": ${data.totalResults} (mostrando ${cpes.length})`);

  const rows = [];
  for (const c of cpes.slice(0, 15)) {
    const title = c.titles?.find((t) => t.lang === 'en')?.title || '';
    let cves = '?';
    try {
      const d = await nvd(`https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=${encodeURIComponent(c.cpeName)}&isVulnerable&resultsPerPage=1`);
      cves = d.totalResults;
    } catch (e) {
      cves = `error ${e.message}`;
    }
    rows.push({ cpe: c.cpeName, titulo: title.slice(0, 45), cves });
    await sleep(delay);
  }
  console.table(rows);
}

main().catch((e) => console.error(e));