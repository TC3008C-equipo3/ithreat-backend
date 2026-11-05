const fs = require('fs');
const path = require('path');

// Guarda el JSON tal cual llegó, en raw-data/<fuente>/ con fecha y hora en el nombre.
// Es el equivalente local de S3 RAW DATA.
function saveRawData(source, data) {
  const dir = path.join(__dirname, '..', 'raw-data', source);
  fs.mkdirSync(dir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const file = path.join(dir, `${source}-${stamp}.json`);
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
  return file;
}

module.exports = { saveRawData };