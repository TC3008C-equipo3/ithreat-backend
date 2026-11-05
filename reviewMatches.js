const d = require('./data/filter1-results.json');
d.filter((m) => m.needs_review).forEach((m) => {
  console.log(`${m.cve_id} | ${m.technology} | ${m.vuln_status} | CVSS ${m.cvss_score}`);
  console.log(`  ${m.description.slice(0, 220)}\n`);
});