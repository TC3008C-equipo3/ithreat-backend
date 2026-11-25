const IMMEDIATE_RISKS = new Set(['P1', 'P2']);
const REPORT_RISKS = new Set(['P3', 'P4']);

const RISK_RANK = {
  P4: 1,
  P3: 2,
  P2: 3,
  P1: 4,
};

function getRiskLabel(risk) {
  const labels = {
    P1: 'Critical',
    P2: 'High',
    P3: 'Medium',
    P4: 'Low',
  };

  return labels[risk] || 'Unknown';
}

function decideCommunication(finding, state) {
  const currentRisk = finding.effective_risk;
  const previousRisk = state?.last_seen_risk || null;
  const lastImmediateRisk = state?.last_immediate_risk || null;

  // P1 / P2 siempre pertenecen al canal inmediato.
  if (IMMEDIATE_RISKS.has(currentRisk)) {

    // Finding que nunca habíamos visto.
    if (!previousRisk) {
      return {
        type: 'IMMEDIATE_ALERT',
        reason: 'NEW_HIGH_RISK',
        previousRisk: null,
        currentRisk,
      };
    }

    // Ejemplo: P3 -> P2 o P2 -> P1.
    if (RISK_RANK[currentRisk] > RISK_RANK[previousRisk]) {
      return {
        type: 'RISK_ESCALATION',
        reason: 'RISK_INCREASED',
        previousRisk,
        currentRisk,
      };
    }

    // Ejemplo: P1 -> P2.
    if (RISK_RANK[currentRisk] < RISK_RANK[previousRisk]) {
      return {
        type: 'RISK_UPDATE',
        reason: 'RISK_DECREASED_BUT_STILL_HIGH',
        previousRisk,
        currentRisk,
      };
    }

    // Sigue siendo P1/P2, pero nunca se confirmó un envío.
    if (lastImmediateRisk !== currentRisk) {
      return {
        type: 'IMMEDIATE_ALERT',
        reason: 'PENDING_DELIVERY',
        previousRisk,
        currentRisk,
      };
    }

    // Ya fue comunicado y no cambió.
    return {
      type: 'NO_ACTION',
      reason: 'ALREADY_COMMUNICATED',
      previousRisk,
      currentRisk,
    };
  }

  // P3/P4 van al reporte personalizado.
  if (REPORT_RISKS.has(currentRisk)) {
    return {
      type: 'PERSONALIZED_REPORT',
      reason: previousRisk !== currentRisk
        ? 'REPORT_RISK_CHANGED'
        : 'PERIODIC_REPORT',
      previousRisk,
      currentRisk,
    };
  }

  return {
    type: 'NO_ACTION',
    reason: 'UNKNOWN_RISK',
    previousRisk,
    currentRisk,
  };
}

module.exports = {
  decideCommunication,
  getRiskLabel,
};