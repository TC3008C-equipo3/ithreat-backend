const fs = require('fs');
const path = require('path');
const cron = require('node-cron');
const { execFile } = require('child_process');
const { promisify } = require('util');
const { runDueFeeds } = require('./runFeeds');
const { runFilter1 } = require('./filter1');
const { pool } = require('./db/pool');

const execFileAsync = promisify(execFile);

const CRON_EXPR = process.env.CRON_SCHEDULE || '*/5 * * * *'; // revisa cada 5 min qué feeds tocan
const ASSETS_CRON = process.env.ASSETS_CRON || '*/30 * * * *'; // activos (Jira), hallazgos y riesgo/SLA
const TIMEZONE = process.env.CRON_TZ || 'America/Mexico_City';
const DATA_DIR = path.join(__dirname, 'data');
const RUNS_DIR = path.join(DATA_DIR, 'runs');
const FILTER1_FILE = path.join(DATA_DIR, 'filter1-results.json');

const log = (msg) => console.log(`[${new Date().toISOString()}] ${msg}`);

// Scripts que se ejecutan como proceso aparte (heredan las variables del .env)
async function runScript(rel, args = []) {
  log(`Ejecutando ${rel}${args.length ? ` ${args.join(' ')}` : ''}...`);
  const { stdout } = await execFileAsync(process.execPath, [path.join(__dirname, rel), ...args], {
    env: process.env,
    cwd: __dirname,
    maxBuffer: 20 * 1024 * 1024,
  }).catch((err) => {
    throw new Error(`${rel} falló: ${(err.stderr || err.stdout || err.message).toString().trim().split('\n').slice(-6).join(' | ')}`);
  });
  process.stdout.write(stdout);
}

// Trae los activos de Jira a la base. Si Jira no está configurado o falla, no detiene el ciclo.
async function pullJira() {
  if (!['JIRA_SITE', 'JIRA_EMAIL', 'JIRA_API_TOKEN'].every((k) => process.env[k])) {
    log('Jira: faltan credenciales en el .env, se omite este paso.');
    return;
  }
  const args = ['--pull'];
  if (String(process.env.JIRA_RETIRE_MISSING).toLowerCase() === 'true') args.push('--retire-missing');
  try {
    await runScript('db/jiraAssets.js', args);
  } catch (err) {
    log(`Jira no se pudo sincronizar; se sigue con los activos que ya hay en la base. ${err.message}`);
  }
}

let running = false;

// Ciclo de feeds: baja las fuentes que tocan y, si hubo datos, actualiza todo lo demás
async function tick({ force = false, forcedHours = null } = {}) {
  if (running) {
    log('Hay un ciclo en curso; se omite este turno.');
    return;
  }
  running = true;
  try {
    const result = await runDueFeeds({ force, forcedHours });
    if (result.ran.length === 0) return;
    if (!result.anyOk) {
      log('Ninguna fuente devolvió datos; no se actualizan los hallazgos.');
      return;
    }

    log('Aplicando el Filtro 1...');
    await runFilter1();

    // Copia del resultado: el archivo principal se sobrescribe en cada ciclo
    if (fs.existsSync(FILTER1_FILE)) {
      fs.mkdirSync(RUNS_DIR, { recursive: true });
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      fs.copyFileSync(FILTER1_FILE, path.join(RUNS_DIR, `filter1-${stamp}.json`));
    }

    await runScript('db/load.js');
    await pullJira();
    await runScript('db/generateFindings.js');
    await runScript('db/calculateRisk.js');
    log('Ciclo completo.');
  } catch (err) {
    handleError(err);
  } finally {
    running = false;
  }
}

// Ciclo de activos y riesgo: sigue los cambios de Jira y mantiene al día la edad y el SLA
// de los hallazgos aunque no haya feeds nuevos (calculateRisk solo guarda lo que cambió).
async function assetsTick() {
  if (running) {
    log('Hay un ciclo en curso; se omite el ciclo de activos.');
    return;
  }
  running = true;
  try {
    await pullJira();
    await runScript('db/generateFindings.js');
    await runScript('db/calculateRisk.js');
    log('Ciclo de activos y riesgo completo.');
  } catch (err) {
    handleError(err);
  } finally {
    running = false;
  }
}

function handleError(err) {
  log(`Ciclo fallido: ${err.message}`);
  if (/feed_source/.test(err.message)) log('Falta la migración: ejecuta npm run db:migrate');
  if (/risk_config|control_link|v_control_rating/.test(err.message)) log('Faltan migraciones del riesgo: ejecuta npm run db:migrate:risk y npm run db:migrate:controls');
  if (err.code === 'ECONNREFUSED' || /ECONNREFUSED/.test(err.message)) log('No hay conexión con la base de datos: ejecuta npm run db:up');
}

async function main() {
  const args = process.argv.slice(2);
  const force = args.includes('--force');
  const hoursArg = args.find((a) => a.startsWith('--hours='));
  const forcedHours = hoursArg ? Number(hoursArg.split('=')[1]) : null;

  // Una sola corrida de cada tipo, útil para probar
  if (args.includes('--once')) {
    await tick({ force, forcedHours });
    await pool.end();
    return;
  }
  if (args.includes('--assets')) {
    await assetsTick();
    await pool.end();
    return;
  }

  for (const [name, expr] of [['CRON_SCHEDULE', CRON_EXPR], ['ASSETS_CRON', ASSETS_CRON]]) {
    if (!cron.validate(expr)) {
      console.error(`Expresión cron inválida en ${name}: "${expr}"`);
      process.exit(1);
    }
  }

  const feedsTask = cron.schedule(CRON_EXPR, () => tick(), { timezone: TIMEZONE });
  const assetsTask = cron.schedule(ASSETS_CRON, () => assetsTick(), { timezone: TIMEZONE });
  log(`Scheduler activo. Feeds: "${CRON_EXPR}". Activos y riesgo: "${ASSETS_CRON}" (${TIMEZONE}). Ctrl+C para detenerlo.`);
  await tick({ force, forcedHours }); // ciclo inmediato al arrancar
  await assetsTick();

  process.on('SIGINT', async () => {
    log('Deteniendo scheduler...');
    feedsTask.stop();
    assetsTask.stop();
    await pool.end();
    process.exit(0);
  });
}

main().catch((err) => { console.error(err); process.exit(1); });