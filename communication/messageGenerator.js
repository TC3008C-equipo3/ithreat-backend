const {
  generateMessage,
} = require('./llmClient');

const TIMEZONE =
  process.env.REPORT_TIMEZONE ||
  'America/Mexico_City';


function formatDate(value) {
  if (!value) return 'No disponible';

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return new Intl.DateTimeFormat(
    'es-MX',
    {
      timeZone: TIMEZONE,
      dateStyle: 'medium',
      timeStyle: 'short',
    }
  ).format(date);
}


function validateGenericIntro(text) {
  if (!text) {
    throw new Error('Introducción vacía');
  }

  // El LLM NO debe meter datos técnicos.
  // Si lo hace, descartamos su respuesta.
  const forbidden =
    /CVE-|CVSS|\bP[1-4]\b|\bPRD\b|\bQAS\b|\bDEV\b|\d{4}-\d{2}-\d{2}/i;

  if (forbidden.test(text)) {
    throw new Error(
      'El LLM intentó introducir datos técnicos'
    );
  }

  return text.trim();
}


async function generateGenericIntro(
  communicationType
) {
  const data = {
    communicationType,

    instruction:
      'Escribe solamente una introducción profesional y breve, máximo dos frases. ' +
      'No menciones CVE, nivel de riesgo, severidad, CVSS, activo, ambiente, fechas, SLA, responsables ni números. ' +
      'No inventes información. Solo indica que debe revisarse la información de seguridad presentada a continuación.',
  };

  const text = await generateMessage(data);

  return validateGenericIntro(text);
}


// ==================================================
// ALERTA INMEDIATA
// ==================================================

function immediateFallbackIntro() {
  return (
    'Se requiere revisar con prioridad la información de seguridad presentada a continuación ' +
    'y atenderla de acuerdo con la política establecida.'
  );
}


async function generateImmediateCommunication(
  alert,
  decision
) {
  let intro;
  let source;

  try {
    intro =
      await generateGenericIntro(
        decision.type
      );

    source = 'LLM';

  } catch (error) {
    console.warn(
      `⚠️ LLM no disponible o respuesta inválida para finding ${alert.findingId}. Usando fallback.`
    );

    intro = immediateFallbackIntro();
    source = 'FALLBACK';
  }


  const riskChange =
    decision.previousRisk &&
    decision.previousRisk !==
      decision.currentRisk
      ? `Cambio de riesgo: ${decision.previousRisk} → ${decision.currentRisk}\n`
      : '';


  const recipients = alert.recipients
    .map(
      recipient =>
        `${recipient.role}: ${recipient.name}`
    )
    .join(', ');


  const text = `
🚨 ALERTA INMEDIATA DE CIBERSEGURIDAD

${intro}

Tipo de comunicación: ${decision.type}
${riskChange}CVE: ${alert.cve}
Activo: ${alert.asset}
Ambiente: ${alert.environment}
Riesgo: ${alert.risk} / ${alert.riskLabel}
CVSS: ${alert.cvss ?? 'No disponible'}

SLA: ${alert.slaDays ?? 'No disponible'} días
Fecha límite de remediación: ${formatDate(alert.dueAt)}
Vencida: ${alert.overdue ? 'Sí' : 'No'}

Responsables: ${recipients}
  `.trim();


  return {
    source,
    text,
  };
}


// ==================================================
// REPORTES
// ==================================================

function buildReportDetails(report) {
  return report.findings
    .map(
      (finding, index) => `
${index + 1}. ${finding.cve} — ${finding.asset}
   Riesgo: ${finding.risk} / ${finding.riskLabel}
   CVSS: ${finding.cvss ?? 'No disponible'}
   Estado: ${finding.status}
   Fecha límite: ${formatDate(finding.dueAt)}
   Días abierta: ${finding.daysOpen ?? 'No disponible'}
   Vencida: ${finding.overdue ? 'Sí' : 'No'}
      `.trim()
    )
    .join('\n\n');
}


function reportFallbackIntro() {
  return (
    'Este reporte reúne las vulnerabilidades pendientes correspondientes a tus responsabilidades. ' +
    'Revisa el detalle y las fechas límite indicadas.'
  );
}


async function generateReportCommunication(
  report,
  reportType = 'DAILY_SUMMARY'
) {
  let intro;
  let source;

  try {
    intro =
      await generateGenericIntro(
        reportType
      );

    source = 'LLM';

  } catch (error) {
    console.warn(
      '⚠️ LLM no disponible o respuesta inválida para reporte. Usando fallback.'
    );

    intro = reportFallbackIntro();
    source = 'FALLBACK';
  }


  const weekly =
    reportType ===
    'WEEKLY_NEWSFLASH';


  const title = weekly
    ? '📰 NEWSFLASH SEMANAL — VULNERABILIDADES P1–P4'
    : '📋 RESUMEN DIARIO — VULNERABILIDADES P3/P4';


  const text = `
${title}

Owner: ${report.owner.name || 'No asignado'}
Custodian: ${report.custodian.name || 'No asignado'}

${intro}

Total de vulnerabilidades: ${report.findings.length}

${buildReportDetails(report)}
  `.trim();


  return {
    source,
    text,
  };
}


module.exports = {
  generateImmediateCommunication,
  generateReportCommunication,
};