// Parser mínimo de RSS 2.0 sin dependencias (suficiente para ALAS y AWS Security Bulletins)

function decodeEntities(s = '') {
  return s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function tag(block, name) {
  const m = block.match(new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, 'i'));
  if (!m) return '';
  return m[1].replace(/^\s*<!\[CDATA\[|\]\]>\s*$/g, '').trim();
}

function parseRss(xml) {
  const items = [];
  const re = /<item>([\s\S]*?)<\/item>/gi;
  let m;
  while ((m = re.exec(xml)) !== null) {
    // convierte <description/> en <description></description> para no tragarse el item siguiente
    const b = m[1].replace(/<(\w+)\s*\/>/g, '<$1></$1>');
    items.push({
      title: decodeEntities(tag(b, 'title')),
      description: tag(b, 'description'), // sin decodificar: cada conector decide
      link: tag(b, 'link'),
      guid: tag(b, 'guid'),
      pubDate: tag(b, 'pubDate'),
      lastBuildDate: tag(b, 'lastBuildDate'),
    });
  }
  return items;
}

function extractCves(text = '') {
  return [...new Set((text.match(/CVE-\d{4}-\d{4,}/g) || []))];
}

function toIso(dateStr) {
  const d = new Date(dateStr);
  return isNaN(d) ? null : d.toISOString();
}

module.exports = { parseRss, extractCves, decodeEntities, toIso };