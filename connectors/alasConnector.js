const { parseRss, extractCves, toIso } = require('../utils/rssParse');

// Valores por defecto (los usa el modo de prueba y runIngestion.js).
// En el scheduler, feeds y filtros vienen de la tabla feed_source.
const DEFAULT_FEEDS = [
  { platform: 'AL2023', url: 'https://alas.aws.amazon.com/AL2023/alas.rss' },
  { platform: 'AL2', url: 'https://alas.aws.amazon.com/AL2/alas.rss' },
];

const DEFAULT_FILTERS = {
  min_severities: ['critical', 'important'],
  // Termina en * = prefijo (kernel* incluye kernel6.12); sin * = nombre exacto
  watch_packages: ['kernel*', 'containerd', 'runc', 'docker', 'openssl*', 'amazon-ssm-agent', 'systemd*', 'glibc*', 'curl', 'libcurl*'],
  include_livepatch: false,
  window_hours: 24 * 90,
};

const TITLE_RE = /^(\S+)\s+\((\w+)\):\s*(.+)$/; // "ALAS2023-2026-3204 (important): openssl"

function matchesPackage(pkg, patterns) {
  const p = String(pkg || '').toLowerCase();
  return (patterns || []).some((pat) => {
    const x = String(pat).toLowerCase().trim();
    if (!x) return false;
    return x.endsWith('*') ? p.startsWith(x.slice(0, -1)) : p === x;
  });
}

function isWatched(row, filters = {}) {
  const f = { ...DEFAULT_FILTERS, ...filters };
  const sev = (f.min_severities || []).map((s) => String(s).toLowerCase());
  if (!sev.includes(row.severity)) return false;
  if (row.is_livepatch && !f.include_livepatch) return false;
  return matchesPackage(row.package, f.watch_packages);
}

// feeds = [{ platform, url, filters }]; all = true devuelve todo sin filtrar ni limitar por fecha
async function fetchALAS({ sinceHours = null, all = false, feeds = null } = {}) {
  const list = feeds && feeds.length ? feeds : DEFAULT_FEEDS.map((f) => ({ ...f, filters: {} }));
  const rows = [];

  for (const feed of list) {
    const filters = { ...DEFAULT_FILTERS, ...(feed.filters || {}) };
    const hours = sinceHours ?? (all ? null : filters.window_hours);
    const cutoff = hours ? Date.now() - hours * 3600 * 1000 : null;

    const res = await fetch(feed.url, { headers: { 'User-Agent': 'threat-intel-prototype' } });
    if (!res.ok) throw new Error(`ALAS ${feed.platform}: HTTP ${res.status}`);
    const items = parseRss(await res.text());

    for (const it of items) {
      const m = it.title.match(TITLE_RE);
      const published = toIso(it.pubDate);
      const updated = toIso(it.lastBuildDate) || published;
      if (cutoff && new Date(updated).getTime() < cutoff) continue;

      const row = {
        source: 'ALAS',
        platform: feed.platform,
        advisory_id: m ? m[1] : it.title,
        severity: m ? m[2].toLowerCase() : null,
        package: m ? m[3].trim() : null,
        is_livepatch: /LIVEPATCH/i.test(it.title),
        cve_ids: extractCves(it.description), // puede venir vacío
        published_at: published,
        updated_at: updated,
        link: it.link,
      };
      if (all || isWatched(row, filters)) rows.push(row);
    }
  }
  return rows;
}

module.exports = { fetchALAS, isWatched, matchesPackage, FEEDS: DEFAULT_FEEDS, DEFAULT_FILTERS };

if (require.main === module) {
  const { saveRawData } = require('../utils/saveRawData');
  fetchALAS({ all: true })
    .then((all) => {
      const watched = all.filter((r) => isWatched(r));
      console.log(`Avisos en los feeds: ${all.length} | vigilados (severidad + paquetes de nodo): ${watched.length}`);

      const porPaquete = {};
      for (const r of watched) {
        const k = r.package.replace(/[\d.]+$/, ''); // kernel6.12 -> kernel
        const t = (porPaquete[k] ||= { avisos: 0, critical: 0, 'sin CVEs': 0, ultimo: '' });
        t.avisos++;
        if (r.severity === 'critical') t.critical++;
        if (r.cve_ids.length === 0) t['sin CVEs']++;
        if ((r.updated_at || '') > t.ultimo) t.ultimo = r.updated_at.slice(0, 10);
      }
      console.table(porPaquete);
      saveRawData('alas', watched);
    })
    .catch((e) => console.error(e));
}