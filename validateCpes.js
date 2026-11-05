const seed = require('./data/technologies.seed.json');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const headers = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
  const delay = process.env.NVD_API_KEY ? 700 : 6500;

  for (const tech of seed) {
    for (const key of tech.cpe_products) {
      const [vendor, product] = key.split(':');
      const match = `cpe:2.3:a:${vendor}:${product}:*:*:*:*:*:*:*:*`;
      const url = `https://services.nvd.nist.gov/rest/json/cpes/2.0?cpeMatchString=${encodeURIComponent(match)}&resultsPerPage=1`;
      const label = `${tech.name.padEnd(12)} ${key.padEnd(28)}`;
      try {
        const res = await fetch(url, { headers });
        if (!res.ok) {
          console.log(`${label} ERROR ${res.status}`);
        } else {
          const data = await res.json();
          console.log(`${label} ${data.totalResults > 0 ? 'EXISTE' : 'NO EXISTE'} (${data.totalResults} CPEs)`);
        }
      } catch (e) {
        console.log(`${label} ERROR ${e.message}`);
      }
      await sleep(delay);
    }
  }
}

main();