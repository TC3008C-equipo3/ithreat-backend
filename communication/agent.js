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
  markImmediateSent,
  markDailyReported,
  markWeeklyNewsflashSent,
} = require('./stateRepository');

const {
  buildImmediateAlert,
  buildPersonalizedReport,
} = require('./messageBuilder');

const {
  generateImmediateCommunication,
  generateReportCommunication,
} = require('./messageGenerator');

const {
  sendDirectMessage,
} = require('./slackClient');


const IMMEDIATE_TYPES = new Set([
  'IMMEDIATE_ALERT',
  'RISK_ESCALATION',
  'RISK_UPDATE',
]);

const REPORT_RISKS = new Set([
  'P3',
  'P4',
]);

const ALL_RISKS = new Set([
  'P1',
  'P2',
  'P3',
  'P4',
]);

const TIMEZONE =
  process.env.REPORT_TIMEZONE ||
  'America/Mexico_City';


// ==================================================
// FECHAS
// ==================================================

function localDateKey(value) {
  return new Intl.DateTimeFormat(
    'en-CA',
    {
      timeZone: TIMEZONE,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
    }
  ).format(new Date(value));
}


function localWeekKey(value) {
  const local =
    localDateKey(value);

  const [year, month, day] =
    local.split('-').map(Number);

  const date =
    new Date(
      Date.UTC(
        year,
        month - 1,
        day
      )
    );

  const weekday =
    (date.getUTCDay() + 6) % 7;

  date.setUTCDate(
    date.getUTCDate() - weekday
  );

  return date
    .toISOString()
    .slice(0, 10);
}


function wasSentToday(timestamp) {
  if (!timestamp) return false;

  return (
    localDateKey(timestamp) ===
    localDateKey(new Date())
  );
}


function wasSentThisWeek(timestamp) {
  if (!timestamp) return false;

  return (
    localWeekKey(timestamp) ===
    localWeekKey(new Date())
  );
}


// ==================================================
// GROUPING
// ==================================================

function groupByOwnerCustodian(
  findings
) {
  const groups = new Map();

  for (const finding of findings) {
    const key =
      `${finding.owner_id || 'NO_OWNER'}:` +
      `${finding.custodian_id || 'NO_CUSTODIAN'}`;

    if (!groups.has(key)) {
      groups.set(key, {
        ownerId:
          finding.owner_id,

        ownerName:
          finding.owner_name,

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
// RECIPIENTS
// ==================================================

function getReportRecipients(report) {
  const recipients = [];

  if (report.owner.userId) {
    recipients.push({
      role: 'Owner',
      name: report.owner.name,
      slackId: report.owner.slackId,
    });
  }

  if (
    report.custodian.userId &&
    report.custodian.userId !==
      report.owner.userId
  ) {
    recipients.push({
      role: 'Custodian',
      name: report.custodian.name,
      slackId:
        report.custodian.slackId,
    });
  }

  return recipients;
}


async function sendToSlackRecipients(
  recipients,
  text
) {
  if (!recipients.length) {
    throw new Error(
      'No hay destinatarios configurados.'
    );
  }


  const missing =
    recipients.filter(
      recipient =>
        !recipient.slackId ||
        recipient.slackId ===
          'TU_MEMBER_ID'
    );


  if (missing.length) {
    throw new Error(
      `Faltan Slack IDs para: ${
        missing
          .map(
            item =>
              `${item.role} ${item.name}`
          )
          .join(', ')
      }`
    );
  }


  // Si Owner y Custodian apuntan al
  // mismo Slack ID durante el demo,
  // solamente mandamos un mensaje.
  const unique =
    [
      ...new Map(
        recipients.map(
          recipient => [
            recipient.slackId,
            recipient,
          ]
        )
      ).values(),
    ];


  const results = [];

  for (const recipient of unique) {
    const result =
      await sendDirectMessage(
        recipient.slackId,
        text
      );

    results.push({
      name: recipient.name,
      role: recipient.role,
      timestamp:
        result.timestamp,
    });
  }

  return results;
}


// ==================================================
// IMMEDIATE
// ==================================================

async function processImmediate(
  findings,
  dryRun
) {
  console.log(
    '\n🚨 ALERTAS INMEDIATAS\n'
  );


  if (!findings.length) {
    console.log(
      'No hay alertas inmediatas pendientes.'
    );

    return;
  }


  for (const finding of findings) {
    const alert =
      buildImmediateAlert(finding);

    const decision =
      finding.communicationDecision;


    const generated =
      await generateImmediateCommunication(
        alert,
        decision
      );


    console.log(
      '\n======================================'
    );

    console.log(
      `Finding: ${finding.finding_id}`
    );

    console.log(
      `CVE: ${finding.cve_id}`
    );

    console.log(
      `Decision: ${decision.type}`
    );

    console.log(
      `Message source: ${generated.source}`
    );

    console.log(
      '\n' + generated.text
    );


    if (dryRun) {
      console.log(
        '\n[DRY RUN] No se envió a Slack.'
      );

      continue;
    }


    try {
      const results =
        await sendToSlackRecipients(
          alert.recipients,
          generated.text
        );


      // Importante:
      // solo guardamos el envío
      // DESPUÉS de que Slack respondió.
      await markImmediateSent(
        finding.finding_id,
        finding.effective_risk
      );


      console.log(
        '\n✅ Slack confirmó la alerta.'
      );

      console.table(results);

    } catch (error) {
      console.error(
        '\n❌ Error enviando alerta:',
        error.message
      );

      // No marcamos como enviada.
      // Podrá reintentarse.
    }
  }
}


// ==================================================
// PERIODIC REPORTS
// ==================================================

async function processReports(
  findings,
  reportType,
  dryRun
) {
  const weekly =
    reportType ===
    'WEEKLY_NEWSFLASH';


  console.log(
    weekly
      ? '\n📰 NEWSFLASH SEMANAL\n'
      : '\n📋 RESUMEN DIARIO\n'
  );


  if (!findings.length) {
    console.log(
      'No hay vulnerabilidades pendientes para este reporte.'
    );

    return;
  }


  const groups =
    groupByOwnerCustodian(
      findings
    );


  for (const group of groups) {
    const report =
      buildPersonalizedReport(
        group
      );


    const generated =
      await generateReportCommunication(
        report,
        reportType
      );


    console.log(
      '\n======================================'
    );

    console.log(
      `Owner: ${report.owner.name}`
    );

    console.log(
      `Custodian: ${report.custodian.name}`
    );

    console.log(
      `Findings: ${report.findings.length}`
    );

    console.log(
      `Message source: ${generated.source}`
    );

    console.log(
      '\n' + generated.text
    );


    if (dryRun) {
      console.log(
        '\n[DRY RUN] No se envió a Slack.'
      );

      continue;
    }


    try {
      const recipients =
        getReportRecipients(report);


      const results =
        await sendToSlackRecipients(
          recipients,
          generated.text
        );


      // Solo registramos después
      // del envío confirmado.
      for (
        const finding
        of group.findings
      ) {
        if (weekly) {
          await markWeeklyNewsflashSent(
            finding.finding_id
          );
        } else {
          await markDailyReported(
            finding.finding_id
          );
        }
      }


      console.log(
        '\n✅ Slack confirmó el reporte.'
      );

      console.table(results);

    } catch (error) {
      console.error(
        '\n❌ Error enviando reporte:',
        error.message
      );
    }
  }
}


// ==================================================
// MAIN
// ==================================================

async function runAgent() {
  const args =
    new Set(
      process.argv.slice(2)
    );


  const dryRun =
    args.has('--dry-run');


  const runDaily =
    args.has('--daily') ||
    args.has('--all');


  const runWeekly =
    args.has('--weekly') ||
    args.has('--all');


  console.log(
    '\n======================================'
  );

  console.log(
    ' ITHREAT AI_AGENT'
  );

  console.log(
    '======================================'
  );

  console.log(
    `Modo: ${
      dryRun
        ? 'DRY RUN'
        : 'ENVÍO REAL'
    }`
  );


  const findings =
    await getOpenFindings();


  console.log(
    `Findings abiertos: ${findings.length}`
  );


  const states = new Map();

  const immediate = [];


  // ============================================
  // DECISION ENGINE
  // ============================================

  for (const finding of findings) {
    const state =
      await getCommunicationState(
        finding.finding_id
      );


    states.set(
      String(finding.finding_id),
      state
    );


    const decision =
      decideCommunication(
        finding,
        state
      );


    finding.communicationDecision =
      decision;


    if (
      IMMEDIATE_TYPES.has(
        decision.type
      )
    ) {
      immediate.push(finding);
    }


    // El dry-run NO modifica memoria.
    //
    // Para P3/P4 sí podemos registrar
    // el riesgo observado cuando
    // realmente está corriendo.
    if (
      !dryRun &&
      REPORT_RISKS.has(
        finding.effective_risk
      )
    ) {
      await updateLastSeenRisk(
        finding.finding_id,
        finding.effective_risk
      );
    }
  }


  console.log(
    `Alertas inmediatas pendientes: ${immediate.length}`
  );


  // Siempre revisamos P1/P2.
  await processImmediate(
    immediate,
    dryRun
  );


  // ============================================
  // DAILY P3 / P4
  // ============================================

  if (runDaily) {
    const daily =
      findings.filter(
        finding => {
          if (
            !REPORT_RISKS.has(
              finding.effective_risk
            )
          ) {
            return false;
          }


          const state =
            states.get(
              String(
                finding.finding_id
              )
            );


          return !wasSentToday(
            state
              ?.last_daily_reported_at
          );
        }
      );


    await processReports(
      daily,
      'DAILY_SUMMARY',
      dryRun
    );
  }


  // ============================================
  // WEEKLY P1 - P4
  // ============================================

  if (runWeekly) {
    const weekly =
      findings.filter(
        finding => {
          if (
            !ALL_RISKS.has(
              finding.effective_risk
            )
          ) {
            return false;
          }


          const state =
            states.get(
              String(
                finding.finding_id
              )
            );


          return !wasSentThisWeek(
            state
              ?.last_weekly_newsflash_at
          );
        }
      );


    await processReports(
      weekly,
      'WEEKLY_NEWSFLASH',
      dryRun
    );
  }


  if (!runDaily && !runWeekly) {
    console.log(
      '\nSolo se ejecutó revisión inmediata.'
    );
  }


  console.log(
    '\n======================================'
  );

  console.log(
    ' FIN AI_AGENT'
  );

  console.log(
    '======================================\n'
  );
}


// ==================================================
// START
// ==================================================

runAgent()
  .catch(error => {
    console.error(
      '\nAI_AGENT ERROR:'
    );

    console.error(error);

    process.exitCode = 1;
  })
  .finally(async () => {
    await pool.end();
  });