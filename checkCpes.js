const fs = require('fs');
const path = require('path');

const dir = path.join(__dirname, 'raw-data', 'nvd');
const files = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
const nvd = JSON.parse(fs.readFileSync(path.join(dir, files[files.length - 1]), 'utf8'));

const keywords = ['redis', 'nginx', 'node', 'kubernetes', 'postgres', 'kafka', 'envoy', 'spark'];
const found = {};

for (const cve of nvd) {
  for (const e of cve.affected_cpes || []) {
    const p = (typeof e === 'string' ? e : e.criteria).split(':');
    const key = `${p[3]}:${p[4]}`;
    if (keywords.some((k) => key.includes(k))) found[key] = (found[key] || 0) + 1;
  }
}
console.table(found);