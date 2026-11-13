const { pool } = require('../db/pool');

const {
  getOpenFindings,
} = require('./repository');

const {
  getCommunicationType,
} = require('./communicationPolicy');

const {
  buildImmediateAlert,
  buildPersonalizedReport,
} = require('./messageBuilder');


function groupByOwnerCustodian(findings) {
  const groups = new Map();

  for (const finding of findings) {
    const key =
      `${finding.owner_id || 'NO_OWNER'}:` +
      `${finding.custodian_id || 'NO_CUSTODIAN'}`;

    if (!groups.has(key)) {
      groups.set(key, {
        ownerId: finding.owner_id,
        ownerName: finding.owner_name,
        ownerSlackId: finding.owner_slack_id,

        custodianId: finding.custodian_id,
        custodianName: finding.custodian_name,
        custodianSlackId: finding.custodian_slack_id,

        findings: [],
      });
    }

    groups.get(key).findings.push(finding);
  }

  return [...groups.values()];
}


async function runAgentPreview() {
  const findings = await getOpenFindings();

  const immediateFindings = [];
  const reportFindings = [];

  for (const finding of findings) {
    const communicationType =
      getCommunicationType(finding.effective_risk);

    if (communicationType === 'IMMEDIATE_ALERT') {
      immediateFindings.push(finding);
    }

    if (communicationType === 'PERSONALIZED_REPORT') {
      reportFindings.push(finding);
    }
  }


  console.log('\n======================================');
  console.log(' AI_AGENT — COMMUNICATION PREVIEW');
  console.log('======================================\n');

  console.log(`Findings abiertos: ${findings.length}`);
  console.log(
    `Alertas inmediatas P1/P2: ${immediateFindings.length}`
  );
  console.log(
    `Findings para reporte P3/P4: ${reportFindings.length}`
  );


  // -----------------------
  // ALERTAS INMEDIATAS
  // -----------------------

  console.log('\n🚨 ALERTAS INMEDIATAS\n');

  for (const finding of immediateFindings) {
    const alert = buildImmediateAlert(finding);

    console.log('--------------------------------------');
    console.log(
      `${alert.risk} / ${alert.riskLabel}`
    );
    console.log(`Finding: ${alert.findingId}`);
    console.log(`CVE: ${alert.cve}`);
    console.log(`Asset: ${alert.asset}`);
    console.log(`Environment: ${alert.environment}`);
    console.log(`CVSS: ${alert.cvss}`);
    console.log(`Deadline: ${alert.dueAt}`);
    console.log(`Overdue: ${alert.overdue}`);

    console.log('Recipients:');

    for (const recipient of alert.recipients) {
      console.log(
        `  - ${recipient.role}: ${recipient.name}` +
        ` | Slack: ${recipient.slackId || 'SIN SLACK_ID'}`
      );
    }
  }


  // -----------------------
  // REPORTES PERSONALIZADOS
  // -----------------------

  console.log('\n\n📰 REPORTES PERSONALIZADOS\n');

  const groups = groupByOwnerCustodian(reportFindings);

  for (const group of groups) {
    const report = buildPersonalizedReport(group);

    console.log('======================================');
    console.log(`Owner: ${report.owner.name}`);
    console.log(`Custodian: ${report.custodian.name}`);
    console.log(
      `Vulnerabilidades en reporte: ${report.findings.length}`
    );

    console.table(
      report.findings.map((finding) => ({
        finding: finding.findingId,
        cve: finding.cve,
        asset: finding.asset,
        risk: finding.risk,
        level: finding.riskLabel,
        status: finding.status,
        due: finding.dueAt,
        overdue: finding.overdue,
      }))
    );
  }
}


runAgentPreview()
  .catch((error) => {
    console.error('\nAI_AGENT error:');
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await pool.end();
  });