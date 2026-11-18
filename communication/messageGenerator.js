const {
  generateMessage,
} = require('./llmClient');


function formatDate(value) {
  if (!value) return 'No disponible';

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleString('es-MX');
}


// ==================================================
// FALLBACK DETERMINISTA PARA P1 / P2
// ==================================================

function buildImmediateFallback(alert, decision) {
  const riskChange = decision.previousRisk
    ? `Cambio de riesgo: ${decision.previousRisk} -> ${decision.currentRisk}\n`
    : '';

  const recipients = alert.recipients
    .map(
      (recipient) =>
        `${recipient.role}: ${recipient.name}`
    )
    .join(', ');

  return `
ALERTA DE CIBERSEGURIDAD

Tipo: ${decision.type}
Riesgo: ${alert.risk} / ${alert.riskLabel}
${riskChange}CVE: ${alert.cve}
Activo: ${alert.asset}
Ambiente: ${alert.environment}
CVSS: ${alert.cvss}
Fecha límite: ${formatDate(alert.dueAt)}
Vencida: ${alert.overdue ? 'Sí' : 'No'}

Responsables: ${recipients}

Se requiere revisión de esta vulnerabilidad de acuerdo con la política de riesgo establecida.
  `.trim();
}


// ==================================================
// FALLBACK DETERMINISTA PARA P3 / P4
// ==================================================

function buildReportFallback(report) {
  const findings = report.findings
    .map(
      (finding) =>
        `- ${finding.cve} | ${finding.asset} | ${finding.risk} / ${finding.riskLabel} | Fecha límite: ${formatDate(finding.dueAt)}`
    )
    .join('\n');

  return `
REPORTE PERSONALIZADO DE VULNERABILIDADES

Owner: ${report.owner.name}
Custodian: ${report.custodian.name}

Vulnerabilidades abiertas: ${report.findings.length}

${findings}
  `.trim();
}


// ==================================================
// GENERACIÓN CON LLM PARA ALERTAS
// ==================================================

async function generateImmediateCommunication(
  alert,
  decision
) {
  const data = {
    communicationType: decision.type,
    reason: decision.reason,

    previousRisk: decision.previousRisk,
    currentRisk: decision.currentRisk,

    cve: alert.cve,
    asset: alert.asset,
    environment: alert.environment,

    cvss: alert.cvss,

    risk: alert.risk,
    riskLabel: alert.riskLabel,

    slaDays: alert.slaDays,
    dueAt: alert.dueAt,
    overdue: alert.overdue,

    recipients: alert.recipients.map(
      (recipient) => ({
        role: recipient.role,
        name: recipient.name,
      })
    ),
  };

  try {
    const text = await generateMessage(data);

    return {
      source: 'LLM',
      text,
    };
  } catch (error) {
    console.warn(
      `⚠️ Ollama no disponible para finding ${alert.findingId}. Usando fallback.`
    );

    console.warn(
      `Motivo: ${error.message}`
    );

    return {
      source: 'FALLBACK',
      text: buildImmediateFallback(
        alert,
        decision
      ),
    };
  }
}


// ==================================================
// GENERACIÓN CON LLM PARA REPORTES
// ==================================================

async function generateReportCommunication(
  report
) {
  const data = {
    communicationType:
      'PERSONALIZED_REPORT',

    owner: report.owner.name,
    custodian: report.custodian.name,

    totalFindings: report.findings.length,

    findings: report.findings.map(
      (finding) => ({
        cve: finding.cve,
        asset: finding.asset,

        risk: finding.risk,
        riskLabel: finding.riskLabel,

        cvss: finding.cvss,

        status: finding.status,
        dueAt: finding.dueAt,
        daysOpen: finding.daysOpen,
        overdue: finding.overdue,
      })
    ),
  };

  try {
    const text = await generateMessage(data);

    return {
      source: 'LLM',
      text,
    };
  } catch (error) {
    console.warn(
      '⚠️ Ollama no disponible para reporte personalizado. Usando fallback.'
    );

    console.warn(
      `Motivo: ${error.message}`
    );

    return {
      source: 'FALLBACK',
      text: buildReportFallback(report),
    };
  }
}


module.exports = {
  generateImmediateCommunication,
  generateReportCommunication,
};