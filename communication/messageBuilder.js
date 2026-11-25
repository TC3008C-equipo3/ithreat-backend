const { getRiskLabel } = require('./communicationPolicy');

function getRecipients(finding) {
  const recipients = [];

  if (finding.owner_id) {
    recipients.push({
      userId: finding.owner_id,
      role: 'Owner',
      name: finding.owner_name,
      slackId: finding.owner_slack_id,
    });
  }

  if (
    finding.custodian_id &&
    finding.custodian_id !== finding.owner_id
  ) {
    recipients.push({
      userId: finding.custodian_id,
      role: 'Custodian',
      name: finding.custodian_name,
      slackId: finding.custodian_slack_id,
    });
  }

  return recipients;
}

function buildImmediateAlert(finding) {
  return {
    type: 'IMMEDIATE_ALERT',

    risk: finding.effective_risk,
    riskLabel: getRiskLabel(finding.effective_risk),

    findingId: finding.finding_id,
    cve: finding.cve_id,

    asset: finding.asset_name,
    environment: finding.environment,

    cvss: finding.cvss_score,

    slaDays: finding.sla_days,
    dueAt: finding.sla_due_at,
    overdue: finding.sla_overdue,

    recipients: getRecipients(finding),
  };
}

function buildPersonalizedReport(group) {
  return {
    type: 'PERSONALIZED_REPORT',

    owner: {
      userId: group.ownerId,
      name: group.ownerName,
      slackId: group.ownerSlackId,
    },

    custodian: {
      userId: group.custodianId,
      name: group.custodianName,
      slackId: group.custodianSlackId,
    },

    findings: group.findings.map((finding) => ({
      findingId: finding.finding_id,
      cve: finding.cve_id,
      asset: finding.asset_name,

      risk: finding.effective_risk,
      riskLabel: getRiskLabel(finding.effective_risk),

      cvss: finding.cvss_score,

      status: finding.status,
      dueAt: finding.sla_due_at,
      daysOpen: finding.days_open,
      overdue: finding.sla_overdue,
    })),
  };
}

module.exports = {
  buildImmediateAlert,
  buildPersonalizedReport,
};