const { fetchKEV } = require('./connectors/kevConnector');
const { fetchNVD } = require('./connectors/nvdConnector');
const { fetchEPSS } = require('./connectors/epssConnector');
const { fetchRSS } = require('./connectors/rssConnector');
const { fetchALAS } = require('./connectors/alasConnector');
const { fetchAwsBulletins } = require('./connectors/awsBulletinsConnector');
const { saveRawData } = require('./utils/saveRawData');

const CVE_REGEX = /CVE-\d{4}-\d{4,}/g;

// Los feeds de ALAS traen todo el historial (miles de avisos); nos quedamos con los últimos 90 días
const ADVISORY_WINDOW_HOURS = 24 * 90;

// Si una fuente falla, las demás siguen
async function safe(name, fn) {
  try {
    return await fn();
  } catch (err) {
    console.error(`[${name}] falló: ${err.message}`);
    return [];
  }
}

async function runIngestion({ hoursBack = 24 } = {}) {
  const [kev, nvd, rss, alas, bulletins] = await Promise.all([
    safe('KEV', () => fetchKEV()),
    safe('NVD', () => fetchNVD({ hoursBack })),
    safe('RSS', () => fetchRSS()),
    safe('ALAS', () => fetchALAS({ sinceHours: ADVISORY_WINDOW_HOURS })),
    safe('AWS Bulletins', () => fetchAwsBulletins()),
  ]);

  // CVE-IDs que se mencionan dentro de las noticias
  const rssCveIds = rss.flatMap((item) =>
    `${item.title} ${item.summary}`.match(CVE_REGEX) || []
  );

  // CVE-IDs de los boletines de AWS (son pocos)
  const bulletinCveIds = bulletins.flatMap((b) => b.cve_ids || []);

  // Todos los CVE-IDs de esta corrida, sin repetir (solo para el resumen)
  // ALAS no entra aquí: sus avisos de kernel traen cientos de CVEs cada uno
  const cveIds = [...new Set([
    ...kev.map((v) => v.cve_id),
    ...nvd.map((v) => v.cve_id),
    ...rssCveIds,
    ...bulletinCveIds,
  ])];

  // EPSS solo para lo que viene de noticias y boletines (pocos y de alta señal).
  // El Filtro 1 ya consulta EPSS para sus coincidencias, así que no hace falta pedir miles de IDs aquí.
  const epssIds = [...new Set([...rssCveIds, ...bulletinCveIds])];
  const epss = epssIds.length > 0 ? await safe('EPSS', () => fetchEPSS(epssIds)) : [];

  saveRawData('kev', kev);
  saveRawData('nvd', nvd);
  saveRawData('rss', rss);
  saveRawData('alas', alas);
  saveRawData('aws-bulletins', bulletins);
  saveRawData('epss', epss);

  const summary = {
    kev: kev.length,
    nvd: nvd.length,
    rss: rss.length,
    alas: alas.length,
    aws_bulletins: bulletins.length,
    cve_ids_unicos: cveIds.length,
    epss: epss.length,
  };
  console.log('Resumen de la corrida:', summary);
  return { kev, nvd, rss, alas, bulletins, epss, summary };
}

if (require.main === module) {
  const hours = Number(process.argv[2]) || 24;
  runIngestion({ hoursBack: hours }).catch((err) => console.error(err));
}

module.exports = { runIngestion };