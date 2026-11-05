const fs = require('fs');
const path = require('path');

const REPORT_DIR = path.join(__dirname, '..', 'data', 'nessus');
const HEADER_RE = /^(\d{3,7}) - (.+)$/;           // "100634 - Redis Server Unprotected by Password Authentication"
const PROTO_RE = /^(tcp|udp|icmp)\/(\d+)(?:\/(\S+))?/i; // "tcp/6379/redis_server"

// ---------- HTML / texto -> líneas ----------
function decodeEntities(s) {
  return s
    .replace(/&nbsp;/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&amp;/g, '&');
}

// Acepta el .html que descarga Nessus o el texto copiado del navegador
function toLines(raw) {
  let t = raw;
  if (/<(html|body|div|table)\b/i.test(raw)) {
    t = raw
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/<style[\s\S]*?<\/style>/gi, '')
      .replace(/<br\s*\/?>/gi, '\n')
      .replace(/<\/(td|th)>/gi, '\t')
      .replace(/<\/(div|p|tr|li|h[1-6]|table|pre|section|header|footer|ul|ol|tbody|thead)>/gi, '\n')
      .replace(/<[^>]+>/g, '');
    t = decodeEntities(t);
  }
  return t
    .replace(/\r/g, '')
    .split('\n')
    .map((l) => l.replace(/[ \t]*\t[ \t]*/g, '\t').trim())
    .filter(Boolean);
}

const number = (s) => {
  const m = String(s ?? '').match(/^\d+(?:\.\d+)?/);
  return m ? parseFloat(m[0]) : null;
};

// ---------- un hallazgo (bloque entre dos encabezados de plugin) ----------
function finishBlock(b) {
  const L = b.lines;
  const idx = (re) => L.findIndex((x) => re.test(x.split('\t')[0].trim()));

  // valor de un campo: en la misma línea (separado por tab) o en la línea siguiente
  const field = (re) => {
    const i = idx(re);
    if (i < 0) return null;
    const rest = L[i].split('\t').slice(1).join(' ').trim();
    return rest || L[i + 1] || null;
  };

  const risk = field(/^Risk Factor$/i);
  const cvss3 = number(field(/^CVSS v3(\.\d)? Base Score$/i)) ?? number(field(/^CVSS v4(\.\d)? Base Score$/i));
  const cvss2 = number(field(/^CVSS v2(\.\d)? Base Score$/i));
  const epss = number(field(/^EPSS Score$/i));

  // CVE solo de la sección de referencias (no del texto de salida del plugin)
  const r0 = idx(/^References$/i);
  const p0 = idx(/^Plugin Information$/i);
  const refText = r0 >= 0 ? L.slice(r0, p0 > r0 ? p0 : undefined).join('\n') : '';
  const cves = [...new Set(refText.match(/CVE-\d{4}-\d{4,}/g) || [])];

  const s0 = idx(/^Solution$/i);
  const rf0 = idx(/^Risk Factor$/i);
  const solution = s0 >= 0 ? L.slice(s0 + 1, rf0 > s0 ? rf0 : s0 + 4).join(' ').trim() || null : null;

  const o0 = idx(/^Plugin Output$/i);
  let protocol = null;
  let port = null;
  let service = null;
  let output = '';
  if (o0 >= 0) {
    const out = L.slice(o0 + 1);
    const m = (out[0] || '').match(PROTO_RE);
    if (m) {
      protocol = m[1].toLowerCase();
      port = Number(m[2]);
      service = m[3] || null;
      output = out.slice(1).join('\n');
    } else {
      output = out.join('\n');
    }
  }

  return {
    plugin_id: b.plugin_id,
    name: b.name,
    risk: risk || 'None',
    cvss: cvss3 ?? cvss2,
    cvss_version: cvss3 != null ? 3 : cvss2 != null ? 2 : null,
    epss,
    cves,
    synopsis: field(/^Synopsis$/i),
    solution,
    protocol,
    port: port === 0 ? null : port, // puerto 0 = hallazgo del equipo completo
    service,
    evidence: output.slice(0, 1500),
  };
}

// ---------- reporte completo ----------
function parseNessusReport(filePath) {
  const lines = toLines(fs.readFileSync(filePath, 'utf8'));
  const scan = { file: path.basename(filePath), start: null, end: null };
  const hosts = [];
  let host = null;
  let cur = null;
  let pendingHost = false;

  const flush = () => {
    if (cur && host) host.findings.push(finishBlock(cur));
    cur = null;
  };

  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    let m;

    if (!cur && (m = l.match(/^Start time:\s*(.+)$/i))) { scan.start = scan.start || m[1]; continue; }
    if (!cur && (m = l.match(/^End time:\s*(.+)$/i))) { scan.end = m[1]; continue; }

    if (/^Host Information$/i.test(l)) { flush(); pendingHost = true; continue; }
    if ((pendingHost || !host) && (m = l.match(/^IP:\s*(\S+)/i))) {
      host = { ip: m[1], os: null, findings: [] };
      hosts.push(host);
      pendingHost = false;
      continue;
    }
    if (host && !cur && (m = l.match(/^OS:\s*(.+)$/i))) { host.os = m[1]; continue; }

    // Encabezado de plugin: "ID - nombre" seguido de "-" o de "Synopsis"
    if (host && (m = l.match(HEADER_RE)) && /^(-|Synopsis)$/i.test(lines[i + 1] || '')) {
      flush();
      cur = { plugin_id: Number(m[1]), name: m[2].trim(), lines: [] };
      continue;
    }
    if (cur) cur.lines.push(l);
  }
  flush();
  return { scan, hosts };
}

// Lo más reciente de data/nessus (.html o .txt)
function findLatestReport() {
  if (!fs.existsSync(REPORT_DIR)) return null;
  const files = fs
    .readdirSync(REPORT_DIR)
    .filter((f) => /\.(html?|txt)$/i.test(f))
    .map((f) => ({ f, t: fs.statSync(path.join(REPORT_DIR, f)).mtimeMs }))
    .sort((a, b) => b.t - a.t);
  return files.length ? path.join(REPORT_DIR, files[0].f) : null;
}

module.exports = { parseNessusReport, findLatestReport };

if (require.main === module) {
  const file = process.argv[2] ? path.resolve(process.argv[2]) : findLatestReport();
  if (!file) {
    console.error('No hay reportes. Guarda el .html de Nessus en data/nessus/ o pasa la ruta como argumento.');
    process.exit(1);
  }
  const { scan, hosts } = parseNessusReport(file);
  console.log(`Reporte: ${scan.file} | inicio: ${scan.start || '?'} | fin: ${scan.end || '?'}`);
  if (!hosts.length) {
    console.error('No se encontró ningún equipo en el reporte. Prueba abriéndolo en el navegador, Ctrl+A, Ctrl+C y pegándolo en un .txt.');
    process.exit(1);
  }
  for (const h of hosts) {
    const real = h.findings.filter((f) => f.risk !== 'None');
    console.log(`\nEquipo ${h.ip} (${h.os || 'SO desconocido'}): ${h.findings.length} resultados, ${real.length} con riesgo`);
    console.table(
      h.findings.map((f) => ({
        plugin: f.plugin_id,
        nombre: f.name.slice(0, 48),
        riesgo: f.risk,
        cvss: f.cvss,
        epss: f.epss,
        puerto: f.port === null ? '(equipo)' : `${f.protocol}/${f.port}`,
        cves: f.cves.join(' '),
      }))
    );
  }
}