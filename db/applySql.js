const fs = require('fs');
const path = require('path');
const { pool } = require('./pool');

// Aplica un archivo .sql a la base, con las mismas credenciales que usan los demás scripts.
// Uso: node db/applySql.js db/006_risk.sql
// Va dentro de una sola transacción: si algo falla, no queda nada a medias.
async function main() {
  const file = process.argv[2];
  if (!file) {
    console.error('Uso: node db/applySql.js <archivo.sql>');
    process.exitCode = 1;
    return;
  }
  const client = await pool.connect();
  try {
    const sql = fs.readFileSync(path.resolve(file), 'utf8').replace(/^﻿/, '');
    if (!sql.trim()) throw new Error('el archivo está vacío');
    await client.query(sql);
    console.log(`Aplicado: ${file}`);
  } catch (err) {
    console.error(`Falló ${file}: ${err.message}`);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

main();