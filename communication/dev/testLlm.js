const {
  generateMessage,
} = require('../llmClient');


async function main() {
  const testFinding = {
    communicationType: 'RISK_ESCALATION',

    previousRisk: 'P3',
    currentRisk: 'P2',

    cve: 'CVE-2099-9003',

    asset: 'Spark Analytics',
    environment: 'PRD',

    cvss: 6.5,

    slaDays: 30,
    dueAt: '2026-12-07',

    owner: 'Equipo Datos',
    custodian: 'Equipo Datos',
  };


  console.log('\nEnviando finding al LLM...\n');

  const message = await generateMessage(
    testFinding
  );

  console.log('==============================');
  console.log(' MENSAJE GENERADO POR EL LLM');
  console.log('==============================\n');

  console.log(message);
}


main().catch((error) => {
  console.error('\nError probando Ollama:');
  console.error(error);
  process.exitCode = 1;
});