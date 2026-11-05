const { parseRss, extractCves, decodeEntities, toIso } = require('../utils/rssParse');

const DEFAULT_URL = 'https://aws.amazon.com/security/security-bulletins/feed/';

// Valores por defecto; en el scheduler vienen de feed_source.filters
const DEFAULT_STRONG = [
  'EKS', 'VPC CNI', 'ElastiCache', 'Redis', 'MSK', 'Kafka', 'RDS', 'PostgreSQL',
  'CloudFront', 'WAF', 'Route 53', 'Elastic Load Balancing', 'Application Load Balancer',
  'Cognito', 'Systems Manager', 'SSM', 'Linux kernel', 'nginx', 'Node.js',
];
const DEFAULT_WEAK = ['EC2', 'Lambda', 'S3', 'EFS', 'CSI', 'Aurora', 'Fargate', 'Kubernetes'];

// Frases con las que AWS dice que el cliente no tiene que hacer nada
const NO_ACTION_RE = /no (?:customer )?action (?:is )?required|do(?:es)? not need to take action/i;

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const compile = (list) =>
  (list || []).filter(Boolean).map((k) => [k, new RegExp('(^|[^A-Za-z0-9])' + escapeRe(String(k)) + '([^A-Za-z0-9]|$)', 'i')]);

function htmlToText(html) {
  return decodeEntities(html)
    .replace(/<br\s*\/?>/gi, ' ')
    .replace(/<\/p>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

async function fetchAwsBulletins({
  sinceHours = null,
  url = DEFAULT_URL,
  strongKeywords = DEFAULT_STRONG,
  weakKeywords = DEFAULT_WEAK,
} = {}) {
  const strongRes = compile(strongKeywords);
  const weakRes = compile(weakKeywords);
  const cutoff = sinceHours ? Date.now() - sinceHours * 3600 * 1000 : null;

  const res = await fetch(url, { headers: { 'User-Agent': 'threat-intel-prototype' } });
  if (!res.ok) throw new Error(`AWS Security Bulletins: HTTP ${res.status}`);
  const items = parseRss(await res.text());
  const rows = [];

  for (const it of items) {
    const published = toIso(it.pubDate);
    if (cutoff && new Date(published).getTime() < cutoff) continue;

    const text = htmlToText(it.description);
    const idFromLink = (it.link.match(/\/rss\/(\d{4}-\d+-aws)\//i) || [])[1];
    const bulletinId = (text.match(/Bulletin ID:\s*(\d{4}-\d+-AWS)/i) || [])[1] || (idFromLink || '').toUpperCase();
    const impacted = (text.match(/(?:Impacted|Affected)\s+(?:products\s*(?:&|and)\s*)?versions:\s*(.+?)(?=\s*Please refer|$)/i) || [])[1] || null;

    const haystack = `${it.title} ${text}`;
    const strongHits = strongRes.filter(([, re]) => re.test(haystack)).map(([k]) => k);
    const weakHits = weakRes.filter(([, re]) => re.test(haystack)).map(([k]) => k);

    let relevance = 'baja';
    if (strongHits.length) relevance = 'alta';
    else if (weakHits.length) relevance = 'revisar';

    rows.push({
      source: 'AWS_BULLETIN',
      bulletin_id: bulletinId,
      title: it.title,
      cve_ids: extractCves(`${it.title} ${text}`),
      impacted_versions: impacted ? impacted.slice(0, 300) : null,
      relevance,                                  // alta | revisar | baja
      relevant: relevance === 'alta',
      matched_keywords: [...strongHits, ...weakHits],
      no_action_phrase: NO_ACTION_RE.test(text),  // AWS dice "sin acción requerida": revisar a mano
      description_empty: text.length === 0,       // se llena después: volver a consultar
      published_at: published,
      link: it.link,
    });
  }
  return rows;
}

module.exports = { fetchAwsBulletins, STRONG: DEFAULT_STRONG, WEAK: DEFAULT_WEAK };

if (require.main === module) {
  const { saveRawData } = require('../utils/saveRawData');
  fetchAwsBulletins()
    .then((rows) => {
      const por = { alta: 0, revisar: 0, baja: 0 };
      rows.forEach((r) => { por[r.relevance]++; });
      console.log(`Boletines: ${rows.length} | alta: ${por.alta} | revisar: ${por.revisar} | baja: ${por.baja} | sin descripción todavía: ${rows.filter((r) => r.description_empty).length}`);

      const orden = { alta: 0, revisar: 1, baja: 2 };
      const mostrar = rows
        .filter((r) => r.relevance !== 'baja')
        .sort((a, b) => orden[a.relevance] - orden[b.relevance] || (b.published_at || '').localeCompare(a.published_at || ''));

      console.table(mostrar.slice(0, 20).map((r) => ({
        id: r.bulletin_id,
        nivel: r.relevance,
        servicios: r.matched_keywords.join(','),
        sin_accion: r.no_action_phrase ? 'sí' : '',
        cves: r.cve_ids.join(' '),
        publicado: r.published_at?.slice(0, 10),
      })));
      saveRawData('aws-bulletins', rows);
    })
    .catch((e) => console.error(e));
}