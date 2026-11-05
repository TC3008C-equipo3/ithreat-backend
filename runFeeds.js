const { fetchKEV } = require('./connectors/kevConnector');
const { fetchNVD } = require('./connectors/nvdConnector');
const { fetchEPSS } = require('./connectors/epssConnector');
const { fetchRSS } = require('./connectors/rssConnector');
const { fetchALAS } = require('./connectors/alasConnector');
const { fetchAwsBulletins } = require('./connectors/awsBulletinsConnector');
const { saveRawData } = require('./utils/saveRawData');
const { loadFeeds, isDue, recordRun } = require('./db/feedConfig');

const CVE_REGEX = /CVE-\d{4}-\d{4,}/g;
const FIRST_RUN_HOURS = 24;       // ventana de NVD si nunca se ha corrido
const OVERLAP_HOURS = 1;          // traslape para no perder CVEs en el borde
const MAX_CATCHUP_HOURS = 24 * 30; // tope tras mucho tiempo apagado

const platformFromUrl = (url = '') => ((url.match(/\/(AL2023|AL2)\/alas\.rss/i) || [])[1] || '').toUpperCase() || null;

function nvdHoursBack(feed, startedAt, forcedHours) {
  if (forcedHours) return forcedHours;
  if (!feed.last_success_at) return FIRST_RUN_HOURS;
  const sinceHours = (startedAt - new Date(feed.last_success_at)) / 3600000;
  return Math.min(MAX_CATCHUP_HOURS, Math.max(2, Math.ceil(sinceHours + OVERLAP_HOURS)));
}

// Un manejador por tipo de fuente. Recibe los feeds ACTIVOS de ese tipo.
// ok = false significa "sin datos": no se avanza la fecha de última corrida exitosa.
const HANDLERS = {
  KEV: async () => {
    const rows = await fetchKEV();
    saveRawData('kev', rows);
    return { count: rows.length, ok: rows.length > 0 };
  },

  NVD: async (feeds, ctx) => {
    const hoursBack = nvdHoursBack(feeds[0], ctx.startedAt, ctx.forcedHours);
    const rows = await fetchNVD({ hoursBack });
    saveRawData('nvd', rows);
    return { count: rows.length, ok: rows.length > 0, note: `ventana de ${hoursBack} h` };
  },

  RSS: async () => {
    const rows = await fetchRSS();
    saveRawData('rss', rows);
    const cves = rows.flatMap((item) => `${item.title} ${item.summary}`.match(CVE_REGEX) || []);
    return { count: rows.length, ok: rows.length > 0, cves };
  },

  // Todos los feeds ALAS activos se bajan juntos y van a un solo archivo,
  // para que el Filtro 1 y la carga no vean solo una plataforma
  ALAS: async (feeds) => {
    const cfg = feeds.map((f) => ({ platform: platformFromUrl(f.url) || f.code, url: f.url, filters: f.filters }));
    const rows = await fetchALAS({ feeds: cfg });
    saveRawData('alas', rows);
    return { count: rows.length, ok: true, note: cfg.map((c) => c.platform).join(' + ') };
  },

  AWS_BULLETIN: async (feeds) => {
    const f = feeds[0];
    const rows = await fetchAwsBulletins({
      url: f.url || undefined,
      strongKeywords: f.filters?.strong_keywords,
      weakKeywords: f.filters?.weak_keywords,
    });
    saveRawData('aws-bulletins', rows);
    return { count: rows.length, ok: rows.length > 0, cves: rows.flatMap((b) => b.cve_ids || []) };
  },
};

async function runGroup(type, group, ctx) {
  const ids = group.map((f) => f.feed_source_id);
  try {
    const out = await HANDLERS[type](group, ctx);
    const status = out.ok ? 'ok' : 'sin_datos';
    await recordRun(ids, { status, count: out.count, success: out.ok, startedAt: ctx.startedAt });
    return { type, status, count: out.count, note: out.note || '', cves: out.cves || [] };
  } catch (err) {
    await recordRun(ids, { status: 'error', error: String(err.message).slice(0, 500), startedAt: ctx.startedAt });
    return { type, status: 'error', count: 0, note: err.message, cves: [] };
  }
}

// force = true corre todos los feeds activos aunque no les toque
async function runDueFeeds({ force = false, forcedHours = null } = {}) {
  const startedAt = new Date();
  const feeds = await loadFeeds();
  const ctx = { startedAt, forcedHours };

  const jobs = [];
  for (const type of Object.keys(HANDLERS)) {
    const group = feeds.filter((f) => f.source_type === type && f.enabled);
    if (!group.length) continue;
    if (!force && !group.some((f) => isDue(f, startedAt.getTime()))) continue;
    jobs.push(runGroup(type, group, ctx));
  }
  const results = await Promise.all(jobs);

  // EPSS solo para lo que viene de noticias y boletines (el Filtro 1 consulta el suyo)
  const epssIds = [...new Set(results.flatMap((r) => r.cves))];
  if (epssIds.length > 0) {
    try {
      saveRawData('epss', await fetchEPSS(epssIds));
    } catch (err) {
      console.error(`[EPSS] falló: ${err.message}`);
    }
  }

  if (results.length) {
    console.table(results.map((r) => ({ fuente: r.type, estado: r.status, registros: r.count, nota: r.note })));
  } else {
    console.log('Ningún feed toca correr en este momento.');
  }
  return { ran: results.map((r) => r.type), anyOk: results.some((r) => r.status === 'ok'), results };
}

module.exports = { runDueFeeds };