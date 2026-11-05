// npm install rss-parser
const Parser = require('rss-parser');

const parser = new Parser({
  customFields: { item: ['description'] }, // asegura el campo <description> crudo
});

const FEEDS = [
  { name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews' },
  { name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/' },
];

const CVE_REGEX = /CVE-\d{4}-\d{4,}/g;

async function fetchRSS() {
  const allItems = [];

  for (const feed of FEEDS) {
    try {
      const parsed = await parser.parseURL(feed.url);
      for (const item of parsed.items) {
        const description = item.description || item.contentSnippet || item.content || '';
        const text = `${item.title || ''} ${description}`;
        allItems.push({
          title: item.title,
          link: item.link,
          description,
          source: feed.name,
          published_at: item.isoDate || item.pubDate || null,
          cve_ids: [...new Set(text.match(CVE_REGEX) || [])],
          retrieved_at: new Date().toISOString(),
        });
      }
    } catch (err) {
      console.error(`Error al leer el feed de ${feed.name}:`, err.message);
    }
  }

  const conCve = allItems.filter((a) => a.cve_ids.length > 0).length;
  console.log(`Se encontraron ${allItems.length} artículos (${conCve} mencionan algún CVE)`);
  return allItems;
}

if (require.main === module) {
  fetchRSS()
    .then((d) => console.log(JSON.stringify(d.slice(0, 3), null, 2)))
    .catch((err) => console.error(err));
}

module.exports = { fetchRSS };