CREATE TABLE IF NOT EXISTS findings.communication_state (
  finding_id BIGINT PRIMARY KEY
    REFERENCES findings.finding(finding_id)
    ON DELETE CASCADE,

  last_seen_risk TEXT
    CHECK (last_seen_risk IN ('P1', 'P2', 'P3', 'P4')),

  last_immediate_risk TEXT
    CHECK (last_immediate_risk IN ('P1', 'P2', 'P3', 'P4')),

  last_immediate_at TIMESTAMPTZ,

  last_reported_at TIMESTAMPTZ,

  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);