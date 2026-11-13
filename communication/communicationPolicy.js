const IMMEDIATE_RISKS = new Set(['P1', 'P2']);
const REPORT_RISKS = new Set(['P3', 'P4']);

function getCommunicationType(risk) {
  if (IMMEDIATE_RISKS.has(risk)) {
    return 'IMMEDIATE_ALERT';
  }

  if (REPORT_RISKS.has(risk)) {
    return 'PERSONALIZED_REPORT';
  }

  return 'IGNORE';
}

function getRiskLabel(risk) {
  const labels = {
    P1: 'Critical',
    P2: 'High',
    P3: 'Medium',
    P4: 'Low',
  };

  return labels[risk] || 'Unknown';
}

module.exports = {
  getCommunicationType,
  getRiskLabel,
};