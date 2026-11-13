-- 009_notifications.sql: cola de avisos para el responsable de cada activo (se puede ejecutar varias veces)
--
-- Reglas de aviso (acordadas con el equipo):
--   * Inmediato:  hallazgo nuevo en P1, o que sube a P1 (un aviso por hallazgo, persona y nivel).
--   * Resumen diario: hallazgos P2 nuevos, y P1/P2 con el SLA vencido (el vencido se repite cada día).
--   * P3 y P4 no generan avisos.
-- El destinatario es el custodio y el propietario del activo. Si el activo no tiene ninguno, le toca
-- a los usuarios con rol editor (SOC o Admin).
--
-- Esta migración NO envía nada: deja listos (1) quién debe recibir qué y (2) dónde guardar el mensaje
-- redactado y su estado de envío. Quien redacte (IA o plantilla) y quien envíe a Slack usan estas tablas.

-- 1. findings.notification pasa de ser un registro de envíos a ser la cola de mensajes
ALTER TABLE findings.notification ALTER COLUMN sent_at DROP NOT NULL;
ALTER TABLE findings.notification ALTER COLUMN sent_at DROP DEFAULT;

ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS kind           TEXT NOT NULL DEFAULT 'Immediate';
ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS reason         TEXT;
ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS risk_level     TEXT;
ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS batch_date     DATE;
ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS message        TEXT;
ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS message_source TEXT;
ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS ai_model       TEXT;
ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS status         TEXT NOT NULL DEFAULT 'Pending';
ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS error          TEXT;
ALTER TABLE findings.notification ADD COLUMN IF NOT EXISTS created_at     TIMESTAMPTZ NOT NULL DEFAULT now();

ALTER TABLE findings.notification DROP CONSTRAINT IF EXISTS chk_notification_kind;
ALTER TABLE findings.notification ADD CONSTRAINT chk_notification_kind CHECK (kind IN ('Immediate', 'Digest'));
ALTER TABLE findings.notification DROP CONSTRAINT IF EXISTS chk_notification_reason;
ALTER TABLE findings.notification ADD CONSTRAINT chk_notification_reason CHECK (reason IN ('new_p1', 'new_p2', 'overdue'));
ALTER TABLE findings.notification DROP CONSTRAINT IF EXISTS chk_notification_level;
ALTER TABLE findings.notification ADD CONSTRAINT chk_notification_level CHECK (risk_level IN ('P1', 'P2', 'P3', 'P4'));
ALTER TABLE findings.notification DROP CONSTRAINT IF EXISTS chk_notification_source;
ALTER TABLE findings.notification ADD CONSTRAINT chk_notification_source CHECK (message_source IN ('Template', 'AI'));
-- Pending: por enviar | Sent: enviado | Failed: falló el envío (se puede reintentar) | Skipped: no se avisa (línea base)
ALTER TABLE findings.notification DROP CONSTRAINT IF EXISTS chk_notification_status;
ALTER TABLE findings.notification ADD CONSTRAINT chk_notification_status CHECK (status IN ('Pending', 'Sent', 'Failed', 'Skipped'));

-- Evita avisos repetidos: el mismo aviso no se puede crear dos veces
CREATE UNIQUE INDEX IF NOT EXISTS uq_notif_immediate ON findings.notification (finding_id, sent_to_user_id, risk_level)
  WHERE kind = 'Immediate';
CREATE UNIQUE INDEX IF NOT EXISTS uq_notif_new_p2 ON findings.notification (finding_id, sent_to_user_id, risk_level)
  WHERE kind = 'Digest' AND reason = 'new_p2';
CREATE UNIQUE INDEX IF NOT EXISTS uq_notif_overdue ON findings.notification (finding_id, sent_to_user_id, batch_date)
  WHERE kind = 'Digest' AND reason = 'overdue';
CREATE INDEX IF NOT EXISTS idx_notification_status ON findings.notification (status);

-- 2. A quién se le avisa de cada activo
DROP VIEW IF EXISTS findings.v_notification_candidates CASCADE;
DROP VIEW IF EXISTS findings.v_asset_contacts;

CREATE VIEW findings.v_asset_contacts AS
SELECT x.asset_id, x.user_id, u.name AS user_name, u.email, u.slack_id, x.contact_role
FROM (
  SELECT a.asset_id, a.custodian_id AS user_id, 'Custodian'::text AS contact_role
  FROM context.asset a WHERE a.custodian_id IS NOT NULL
  UNION ALL
  SELECT a.asset_id, a.owner_id, 'Owner'
  FROM context.asset a WHERE a.owner_id IS NOT NULL AND a.owner_id IS DISTINCT FROM a.custodian_id
  UNION ALL
  SELECT a.asset_id, u2.user_id, 'SOC'
  FROM context.asset a, findings.risk_config c, context.app_user u2
  WHERE c.key = 'model' AND a.owner_id IS NULL AND a.custodian_id IS NULL
    AND u2.role IN (SELECT jsonb_array_elements_text(c.value -> 'roles' -> 'editor'))
) x
JOIN context.app_user u ON u.user_id = x.user_id;

-- 3. Qué avisos faltan por crear (ya descontando los que existen)
CREATE VIEW findings.v_notification_candidates AS
WITH open_f AS (
  SELECT cr.finding_id, f.asset_id, f.vulnerability_id, cr.effective_risk, cr.sla_overdue, cr.sla_due_at, cr.days_open
  FROM findings.v_current_risk cr
  JOIN findings.finding f ON f.finding_id = cr.finding_id
  WHERE f.status IN ('Open', 'In progress') AND cr.effective_risk IS NOT NULL
), cand AS (
  SELECT *, 'Immediate'::text AS kind, 'new_p1'::text AS reason FROM open_f WHERE effective_risk = 'P1'
  UNION ALL
  SELECT *, 'Digest', 'new_p2' FROM open_f WHERE effective_risk = 'P2'
  UNION ALL
  SELECT *, 'Digest', 'overdue' FROM open_f WHERE effective_risk IN ('P1', 'P2') AND sla_overdue
)
SELECT c.finding_id, k.user_id, k.user_name, k.slack_id, k.contact_role,
       c.kind, c.reason, c.effective_risk AS risk_level,
       CASE WHEN c.kind = 'Digest' THEN current_date END AS batch_date,
       a.name AS asset_name, a.environment, a.criticality, a.internet_exposed,
       v.cve_id, v.cvss_score, ti.epss_score, COALESCE(ti.kev_listed, false) AS kev_listed,
       c.sla_due_at, c.days_open, c.sla_overdue
FROM cand c
JOIN context.asset a ON a.asset_id = c.asset_id
JOIN findings.vulnerability v ON v.vulnerability_id = c.vulnerability_id
LEFT JOIN findings.v_latest_threat_intel ti ON ti.vulnerability_id = c.vulnerability_id
JOIN findings.v_asset_contacts k ON k.asset_id = c.asset_id
WHERE NOT EXISTS (
  SELECT 1 FROM findings.notification n
  WHERE n.finding_id = c.finding_id AND n.sent_to_user_id = k.user_id
    AND n.kind = c.kind AND n.reason = c.reason
    AND CASE WHEN c.reason = 'overdue' THEN n.batch_date = current_date ELSE n.risk_level = c.effective_risk END
);

-- 4. Todo lo que la IA (o la plantilla) necesita saber de un hallazgo, en un solo JSON
DROP VIEW IF EXISTS findings.v_finding_context CASCADE;
CREATE VIEW findings.v_finding_context AS
SELECT f.finding_id,
  jsonb_build_object(
    'finding', jsonb_build_object('id', f.finding_id, 'status', f.status, 'detected_by', f.detected_by, 'port', f.port,
                                  'first_detected_at', f.first_detected_at, 'verification', f.verification,
                                  'verification_note', f.verification_note),
    'asset', jsonb_build_object('name', a.name, 'description', a.description, 'type', a.asset_type,
                                'architecture', ar.name, 'technology', t.name || ' ' || t.version,
                                'environment', a.environment, 'criticality', a.criticality,
                                'internet_exposed', a.internet_exposed),
    'vulnerability', jsonb_build_object('cve', v.cve_id, 'description', left(v.description, 700),
                                        'cvss', v.cvss_score, 'severity', v.cvss_severity),
    'threat', jsonb_build_object('kev_listed', COALESCE(ti.kev_listed, false), 'kev_date_added', ti.kev_date_added,
                                 'epss', ti.epss_score),
    'risk', jsonb_build_object('level', cr.effective_risk, 'calculated', cr.calculated_risk, 'residual', cr.residual_risk,
                               'override', cr.override_risk, 'override_reason', cr.override_reason,
                               'sla_days', cr.sla_days, 'due_at', cr.sla_due_at, 'days_open', cr.days_open,
                               'overdue', cr.sla_overdue, 'breakdown', cr.score_breakdown),
    'remediation', jsonb_build_object('solution', f.solution, 'fixed_in', tv.fixed_in, 'mitigation', tv.mitigation,
                                      'vendor_advisory_url', tv.vendor_advisory_url,
                                      'nessus_evidence', left(f.evidence, 400)),
    'advisories', COALESCE(adv.items, '[]'::jsonb)
  ) AS context
FROM findings.finding f
JOIN context.asset a ON a.asset_id = f.asset_id
JOIN context.architecture ar ON ar.architecture_id = a.architecture_id
JOIN context.technology t ON t.technology_id = a.technology_id
JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id
JOIN findings.v_current_risk cr ON cr.finding_id = f.finding_id
LEFT JOIN findings.v_latest_threat_intel ti ON ti.vulnerability_id = f.vulnerability_id
LEFT JOIN findings.technology_vulnerability tv ON tv.technology_id = a.technology_id AND tv.vulnerability_id = f.vulnerability_id
LEFT JOIN LATERAL (
  SELECT jsonb_agg(jsonb_build_object('source', ad.source, 'code', ad.advisory_code, 'title', ad.title,
                                      'severity', ad.severity, 'link', ad.link)) AS items
  FROM findings.advisory_cve ac
  JOIN findings.advisory ad ON ad.advisory_id = ac.advisory_id
  WHERE ac.cve_id = v.cve_id
) adv ON true;
