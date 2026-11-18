const { pool } = require('../db/pool');

const {
  getOpenFindings,
} = require('./repository');

const {
  decideCommunication,
} = require('./communicationPolicy');

const {
  getCommunicationState,
  updateLastSeenRisk,
} = require('./stateRepository');

const {
  buildImmediateAlert,
  buildPersonalizedReport,
} = require('./messageBuilder');

const {
  generateImmediateCommunication,
  generateReportCommunication,
} = require('./messageGenerator');


// ==================================================
// AGRUPAR POR OWNER + CUSTODIAN
// ==================================================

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
        ownerSlackId:
          finding.owner_slack_id,

        custodianId:
          finding.custodian_id,
        custodianName:
          finding.custodian_name,
        custodianSlackId:
          finding.custodian_slack_id,

        findings: [],
      });
    }

    groups
      .get(key)
      .findings
      .push(finding);
  }

  return [...groups.values()];
}


// ==================================================
// EJECUCIÓN DEL AGENTE
// ==================================================

async function runAgentPreview() {
  const findings =
    await getOpenFindings();

  const immediateFindings = [];
  const reportFindings = [];
  const noActionFindings = [];


  // ==================================================
  // DECISIONES
  // ==================================================

  for (const finding of findings) {
    const state =
      await getCommunicationState(
        finding.finding_id
      );

    const decision =
      decideCommunication(
        finding,
        state
      );

    finding.communicationDecision =
      decision;


    if (
      decision.type ===
        'IMMEDIATE_ALERT' ||
      decision.type ===
        'RISK_ESCALATION' ||
      decision.type ===
        'RISK_UPDATE'
    ) {
      immediateFindings.push(
        finding
      );
    }


    if (
      decision.type ===
      'PERSONALIZED_REPORT'
    ) {
      reportFindings.push(
        finding
      );
    }


    if (
      decision.type ===
      'NO_ACTION'
    ) {
      noActionFindings.push(
        finding
      );
    }


    // Guardamos solamente qué riesgo
    // observó el agente.
    //
    // Esto NO significa que Slack
    // haya sido enviado.
    await updateLastSeenRisk(
      finding.finding_id,
      finding.effective_risk
    );
  }


  // ==================================================
  // RESUMEN
  // ==================================================

  console.log(
    '\n======================================'
  );

  console.log(
    ' AI_AGENT — COMMUNICATION + LLM PREVIEW'
  );

  console.log(
    '======================================\n'
  );


  console.log(
    `Findings abiertos: ${findings.length}`
  );

  console.log(
    `Comunicaciones inmediatas: ${immediateFindings.length}`
  );

  console.log(
    `Findings para reporte personalizado: ${reportFindings.length}`
  );

  console.log(
    `Sin acción inmediata: ${noActionFindings.length}`
  );


  // ==================================================
  // P1 / P2
  // ==================================================

  console.log(
    '\n\n🚨 COMUNICACIONES INMEDIATAS\n'
  );


  if (
    immediateFindings.length === 0
  ) {
    console.log(
      'No hay alertas inmediatas pendientes.'
    );
  }


  for (
    const finding
    of immediateFindings
  ) {
    const alert =
      buildImmediateAlert(
        finding
      );

    const decision =
      finding.communicationDecision;


    const generated =
      await generateImmediateCommunication(
        alert,
        decision
      );


    console.log(
      '======================================'
    );

    console.log(
      `Finding: ${alert.findingId}`
    );

    console.log(
      `Communication: ${decision.type}`
    );

    console.log(
      `Reason: ${decision.reason}`
    );


    if (
      decision.previousRisk
    ) {
      console.log(
        `Risk change: ${decision.previousRisk} -> ${decision.currentRisk}`
      );
    }


    console.log(
      `Risk: ${alert.risk} / ${alert.riskLabel}`
    );

    console.log(
      `CVE: ${alert.cve}`
    );

    console.log(
      `Asset: ${alert.asset}`
    );


    console.log('\nRecipients:');


    if (
      alert.recipients.length === 0
    ) {
      console.log(
        '  - No hay destinatarios configurados.'
      );
    }


    for (
      const recipient
      of alert.recipients
    ) {
      console.log(
        `  - ${recipient.role}: ${recipient.name}` +
        ` | Slack: ${recipient.slackId || 'SIN SLACK_ID'}`
      );
    }


    console.log(
      `\nMessage source: ${generated.source}`
    );

    console.log(
      '\n----- MENSAJE -----\n'
    );

    console.log(
      generated.text
    );

    console.log(
      '\n-------------------\n'
    );
  }


  // ==================================================
  // P3 / P4
  // ==================================================

  console.log(
    '\n📰 REPORTES PERSONALIZADOS\n'
  );


  const groups =
    groupByOwnerCustodian(
      reportFindings
    );


  if (groups.length === 0) {
    console.log(
      'No hay findings pendientes para reporte personalizado.'
    );
  }


  for (
    const group
    of groups
  ) {
    const report =
      buildPersonalizedReport(
        group
      );


    const generated =
      await generateReportCommunication(
        report
      );


    console.log(
      '======================================'
    );

    console.log(
      `Owner: ${report.owner.name || 'SIN OWNER'}`
    );

    console.log(
      `Custodian: ${report.custodian.name || 'SIN CUSTODIO'}`
    );

    console.log(
      `Vulnerabilidades: ${report.findings.length}`
    );


    console.table(
      report.findings.map(
        (finding) => ({
          finding:
            finding.findingId,

          cve:
            finding.cve,

          asset:
            finding.asset,

          risk:
            finding.risk,

          level:
            finding.riskLabel,

          status:
            finding.status,

          due:
            finding.dueAt,

          overdue:
            finding.overdue,
        })
      )
    );


    console.log(
      `\nMessage source: ${generated.source}`
    );

    console.log(
      '\n----- MENSAJE -----\n'
    );

    console.log(
      generated.text
    );

    console.log(
      '\n-------------------\n'
    );
  }


  // ==================================================
  // NO ACTION
  // ==================================================

  console.log(
    '\n✅ SIN ACCIÓN INMEDIATA\n'
  );


  if (
    noActionFindings.length === 0
  ) {
    console.log(
      'No hay findings en estado NO_ACTION.'
    );
  }


  for (
    const finding
    of noActionFindings
  ) {
    const decision =
      finding.communicationDecision;

    console.log(
      `${finding.finding_id}` +
      ` | ${finding.cve_id}` +
      ` | ${finding.effective_risk}` +
      ` | ${decision.reason}`
    );
  }
}


// ==================================================
// START
// ==================================================

runAgentPreview()
  .catch((error) => {
    console.error(
      '\nAI_AGENT error:'
    );

    console.error(error);

    process.exitCode = 1;
  })
  .finally(async () => {
    await pool.end();
  });