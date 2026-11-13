const { spawnSync } = require('node:child_process');
const path = require('node:path');

// Corre en orden todo lo que mantiene el análisis al día:
//   1. jira:pull   trae los activos de Jira a la base (se salta si no hay credenciales de Jira)
//   2. db:findings genera/cierra hallazgos según los activos y sus tecnologías
//   3. db:risk     recalcula el riesgo (inherente y residual) y el SLA
//
// Reglas: si Jira falla, avisa y sigue con los activos que ya hay en la base.
//         si falla la generación de hallazgos, se detiene (no tiene caso calcular riesgo sobre datos a medias).
//
// Uso:
//   node --env-file=.env db/pipeline.js                 una corrida
//   node --env-file=.env db/pipeline.js --skip-jira     sin el paso de Jira
//   node --env-file=.env db/pipeline.js --retire-missing  Jira marca como RETIRED lo que ya no está en Jira
//   node --env-file=.env db/pipeline.js --every=60      se repite cada 60 minutos (Ctrl+C para detener)
const args = process.argv.slice(2);
const skipJira = args.includes('--skip-jira');
const retireMissing = args.includes('--retire-missing');
const everyArg = (args.find((a) => a.startsWith('--every=')) || '').split('=')[1];
const everyMinutes = everyArg ? Number(everyArg) : null;

if (everyArg && (!Number.isFinite(everyMinutes) || everyMinutes < 1)) {
  console.error('--every debe ser un número de minutos, por ejemplo --every=60');
  process.exit(1);
}

const hasJira = ['JIRA_SITE', 'JIRA_EMAIL', 'JIRA_API_TOKEN'].every((k) => process.env[k]);

const STEPS = [
  {
    name: 'Jira -> activos',
    file: 'jiraAssets.js',
    args: ['--pull', ...(retireMissing ? ['--retire-missing'] : [])],
    skip: skipJira ? 'se pidió saltarlo (--skip-jira)' : !hasJira ? 'faltan JIRA_SITE, JIRA_EMAIL o JIRA_API_TOKEN en el .env' : null,
    stopOnFail: false,
  },
  { name: 'Hallazgos', file: 'generateFindings.js', args: [], skip: null, stopOnFail: true },
  { name: 'Riesgo y SLA', file: 'calculateRisk.js', args: [], skip: null, stopOnFail: true },
];

function runOnce() {
  const started = new Date();
  console.log(`\n===== Pipeline ${started.toLocaleString('es-MX')} =====`);
  const summary = [];
  let failed = false;

  for (const step of STEPS) {
    if (failed && summary.some((s) => s.estado === 'FALLÓ' && s.detiene)) {
      summary.push({ paso: step.name, estado: 'no se corrió', detalle: 'un paso anterior falló', segundos: '' });
      continue;
    }
    if (step.skip) {
      console.log(`\n--- ${step.name}: omitido (${step.skip})`);
      summary.push({ paso: step.name, estado: 'omitido', detalle: step.skip, segundos: '' });
      continue;
    }
    console.log(`\n--- ${step.name}`);
    const t0 = Date.now();
    const r = spawnSync(process.execPath, [path.join(__dirname, step.file), ...step.args], { stdio: 'inherit', env: process.env });
    const seconds = ((Date.now() - t0) / 1000).toFixed(1);
    if (r.status === 0) {
      summary.push({ paso: step.name, estado: 'ok', detalle: '', segundos: seconds });
    } else {
      failed = true;
      summary.push({
        paso: step.name, estado: 'FALLÓ', segundos: seconds, detiene: step.stopOnFail,
        detalle: step.stopOnFail ? 'se detiene el pipeline' : 'se continúa con los datos actuales',
      });
      if (!step.stopOnFail) failed = false;
    }
  }

  console.log('\n===== Resumen =====');
  console.table(summary.map(({ paso, estado, detalle, segundos }) => ({ paso, estado, detalle, segundos })));
  const bad = summary.some((s) => s.estado === 'FALLÓ' && s.detiene !== false);
  const warn = summary.some((s) => s.estado === 'FALLÓ' && s.detiene === false);
  if (warn) console.log('Aviso: un paso no crítico falló; revisa el mensaje de arriba.');
  return !bad;
}

async function main() {
  if (!everyMinutes) {
    process.exitCode = runOnce() ? 0 : 1;
    return;
  }
  console.log(`Pipeline en bucle: cada ${everyMinutes} minutos. Ctrl+C para detenerlo.`);
  for (;;) {
    runOnce();
    console.log(`\nSiguiente corrida a las ${new Date(Date.now() + everyMinutes * 60000).toLocaleTimeString('es-MX')}`);
    await new Promise((resolve) => setTimeout(resolve, everyMinutes * 60000));
  }
}

main();
