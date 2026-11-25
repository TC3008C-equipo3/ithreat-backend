const fs = require('fs');
const path = require('path');
const { pool } = require('./pool');

// Deja la base lista desde cero (o la pone al día si ya existe). Se puede repetir sin problema.
//   1. Si la base está vacía, crea el esquema (schema.sql).
//   2. Aplica en orden todas las migraciones (002 a 017).
//
// Uso:  npm run db:setup      (antes: npm run db:up)
// Todos los archivos son repetibles, así que también sirve para actualizar la base después de un git pull.
const MIGRATIONS = [
  '002_config.sql',
  '003_nessus.sql',
  '004_verification.sql',
  '005_version_confirmed.sql',
  '006_risk.sql',
  '007_controls.sql',
  '008_policies.sql',
  '009_communication.sql',
  '009_notifications.sql',
  '010_risk_views.sql',
  '011_risk_trace.sql',
  '012_risk_narrative.sql',
  '013_risk_review.sql',
  '014_ai_context.sql',
  '015_communication_state.sql',
  '017_asset_cia.sql',
];

async function apply(client, file) {
  const sql = fs.readFileSync(path.join(__dirname, file), 'utf8').replace(/^﻿/, '');
  await client.query(sql);
  console.log(`  ok  ${file}`);
}

async function main() {
  const client = await pool.connect();
  try {
    const { rows } = await client.query(`SELECT to_regclass('context.asset') AS asset`);
    if (!rows[0].asset) {
      console.log('Base vacía: creando el esquema...');
      await apply(client, 'schema.sql');
    } else {
      console.log('El esquema ya existe: se aplican las migraciones pendientes.');
    }
    for (const file of MIGRATIONS) await apply(client, file);
    console.log('\nBase lista.');
  } catch (err) {
    console.error(`\nFalló la preparación de la base: ${err.message}`);
    if (err.code === 'ECONNREFUSED') console.error('No hay conexión con la base: corre npm run db:up y espera unos segundos.');
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

main();