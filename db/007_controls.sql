-- 007_controls.sql: efectividad de controles y riesgo residual (se puede ejecutar varias veces)
-- Corre DESPUÉS de 006_risk.sql. Si vuelves a correr el 006, vuelve a correr este.
--
-- Sigue la clase 1.2.5.1 (efectividad de controles):
--   Riesgo inherente -> efectividad de controles -> riesgo residual
--   Un control es EFECTIVO solo si el diseño es eficaz Y la operación es eficaz, con evidencia de un periodo.
--   Diseño eficaz + operación fallida  = inefectivo
--   Diseño ineficaz + operación buena  = inefectivo (la brecha de diseño persiste)
--   Diseño eficaz + operación parcial  = inefectivo, con mitigación limitada a las desviaciones
--   Un % de cumplimiento no es reducción de riesgo: si hay desviaciones críticas, no es efectivo.
--   Una captura de pantalla prueba la configuración de un momento, no que el control operó en el periodo.
--
-- Contenido:
--   1. context.control               catálogo de controles
--   2. findings.control_assessment   evaluaciones (diseño + operación + evidencia), con historial
--   3. findings.control_link         qué control protege a qué hallazgo o activo, y qué reduce
--   4. findings.v_control_rating     calificación vigente de cada control
--   5. v_current_risk y v_remediation_metrics, ahora con riesgo residual

-- ===== 0. Parámetros del riesgo residual (se agregan al modelo sin tocar lo que ya ajustaste) =====
UPDATE findings.risk_config
SET value = jsonb_set(value, '{residual}',
      '{"assessment_valid_days": 180, "partial_reduction_levels": 0, "max_reduction_levels": 2}'::jsonb, true)
WHERE key = 'model' AND NOT (value ? 'residual');

-- ===== 1. Catálogo de controles =====
CREATE TABLE IF NOT EXISTS context.control (
  control_id   INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  code         TEXT NOT NULL UNIQUE,                      -- CTRL-001
  name         TEXT NOT NULL,
  description  TEXT,                                      -- qué debe lograr: resultado específico y comprobable
  control_type TEXT NOT NULL CHECK (control_type IN ('Preventivo', 'Detectivo', 'Correctivo')),
  owner_id     INT REFERENCES context.app_user ON DELETE SET NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_control_updated ON context.control;
CREATE TRIGGER trg_control_updated BEFORE UPDATE ON context.control
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();
DROP TRIGGER IF EXISTS trg_audit_control ON context.control;
CREATE TRIGGER trg_audit_control AFTER INSERT OR UPDATE ON context.control
  FOR EACH ROW EXECUTE FUNCTION findings.log_changes('control_id');

-- ===== 2. Evaluaciones de controles =====
-- method = con qué ejercicio se obtuvo la evidencia (RCSA, prueba periódica, monitoreo continuo,
--          escaneo, pentest, ejercicio de mesa, simulacro, prueba de recuperación, revisión posincidente)
CREATE TABLE IF NOT EXISTS findings.control_assessment (
  assessment_id       BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  control_id          INT NOT NULL REFERENCES context.control ON DELETE CASCADE,
  assessed_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  assessed_by         INT REFERENCES context.app_user ON DELETE SET NULL,
  method              TEXT NOT NULL CHECK (method IN (
                        'RCSA', 'Periodic test', 'CCM', 'Vulnerability scan', 'Pentest',
                        'Tabletop', 'Drill', 'Recovery test', 'Post-incident review', 'Screenshot')),
  design              TEXT NOT NULL CHECK (design IN ('Effective', 'Ineffective')),
  operation           TEXT NOT NULL CHECK (operation IN ('Effective', 'Partial', 'Ineffective', 'Not tested')),
  period_start        DATE,
  period_end          DATE,
  compliance_pct      NUMERIC(5, 2) CHECK (compliance_pct BETWEEN 0 AND 100),
  critical_deviations BOOLEAN NOT NULL DEFAULT false,
  deviation_note      TEXT,
  evidence            TEXT NOT NULL CHECK (length(btrim(evidence)) > 0),
  notes               TEXT,
  -- La operación se demuestra sobre un periodo concreto
  CONSTRAINT chk_assessment_period CHECK (
    operation = 'Not tested'
    OR (period_start IS NOT NULL AND period_end IS NOT NULL AND period_end >= period_start)),
  -- Una captura de pantalla no demuestra que el control operó
  CONSTRAINT chk_assessment_screenshot CHECK (method <> 'Screenshot' OR operation = 'Not tested'),
  -- Si hay desviaciones críticas (ej. las cuentas con privilegios), hay que explicarlas
  CONSTRAINT chk_assessment_deviation CHECK (
    NOT critical_deviations OR length(btrim(COALESCE(deviation_note, ''))) > 0)
);
CREATE INDEX IF NOT EXISTS idx_control_assessment ON findings.control_assessment (control_id, assessed_at DESC);

-- ===== 3. Qué protege cada control =====
-- Un vínculo apunta a UN hallazgo o a UN activo (en ese caso cubre todos los hallazgos del activo).
-- reduces = qué baja: la probabilidad, el impacto o ambos; reduction_levels = cuántos niveles (1 o 2).
-- La justificación es obligatoria: todo cambio de nivel debe sustentarse con evidencia y criterios.
CREATE TABLE IF NOT EXISTS findings.control_link (
  link_id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  control_id       INT NOT NULL REFERENCES context.control ON DELETE CASCADE,
  finding_id       BIGINT REFERENCES findings.finding ON DELETE CASCADE,
  asset_id         INT REFERENCES context.asset ON DELETE CASCADE,
  reduces          TEXT NOT NULL CHECK (reduces IN ('Probability', 'Impact', 'Both')),
  reduction_levels INT NOT NULL DEFAULT 1 CHECK (reduction_levels BETWEEN 1 AND 2),
  justification    TEXT NOT NULL CHECK (length(btrim(justification)) > 0),
  linked_by        INT REFERENCES context.app_user ON DELETE SET NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_link_scope CHECK ((finding_id IS NULL) <> (asset_id IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_control_link_finding ON findings.control_link (control_id, finding_id) WHERE finding_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_control_link_asset ON findings.control_link (control_id, asset_id) WHERE asset_id IS NOT NULL;

-- ===== 4. Calificación vigente de cada control =====
--   Efectivo     diseño eficaz + operación eficaz + sin desviaciones críticas + evaluación vigente
--   Inefectivo   cualquier otro caso con evidencia
--   Sin evaluar  nunca evaluado, evaluación vencida, o sin prueba de operación
-- Vistas de 009_notifications.sql que dependen de v_current_risk (se vuelven a crear en 009)
-- Vistas de 010_risk_views.sql
DROP VIEW IF EXISTS findings.v_risk_review_queue CASCADE;
DROP VIEW IF EXISTS findings.v_override_log CASCADE;
DROP VIEW IF EXISTS findings.v_risk_explanation CASCADE;
DROP VIEW IF EXISTS findings.v_risk_history CASCADE;
DROP VIEW IF EXISTS findings.v_risk_matrix CASCADE;
DROP VIEW IF EXISTS findings.v_risk_distribution CASCADE;
DROP VIEW IF EXISTS findings.v_risk_before_after CASCADE;
DROP VIEW IF EXISTS findings.v_notification_candidates CASCADE;
DROP VIEW IF EXISTS findings.v_finding_context CASCADE;
DROP VIEW IF EXISTS findings.v_accepted_risks;
DROP VIEW IF EXISTS findings.v_remediation_metrics;
DROP VIEW IF EXISTS findings.v_current_risk CASCADE; -- arrastra las vistas de 009-011, que se recrean después
DROP VIEW IF EXISTS findings.v_control_rating;

CREATE VIEW findings.v_control_rating AS
SELECT c.control_id, c.code, c.name, c.control_type,
       a.assessment_id, a.assessed_at, a.method, a.design, a.operation,
       a.period_start, a.period_end, a.compliance_pct, a.critical_deviations,
       a.assessed_at + make_interval(days => COALESCE(cfg.valid_days, 180)) AS valid_until,
       COALESCE(now() > a.assessed_at + make_interval(days => COALESCE(cfg.valid_days, 180)), false) AS expired,
       CASE
         WHEN a.assessment_id IS NULL THEN 'Sin evaluar'
         WHEN now() > a.assessed_at + make_interval(days => COALESCE(cfg.valid_days, 180)) THEN 'Sin evaluar'
         WHEN a.operation = 'Not tested' THEN 'Sin evaluar'
         WHEN a.design = 'Effective' AND a.operation = 'Effective' AND NOT a.critical_deviations THEN 'Efectivo'
         ELSE 'Inefectivo'
       END AS rating,
       CASE
         WHEN a.assessment_id IS NULL THEN 'Nunca se ha evaluado'
         WHEN now() > a.assessed_at + make_interval(days => COALESCE(cfg.valid_days, 180)) THEN 'La evaluación venció: falta evidencia reciente'
         WHEN a.operation = 'Not tested' THEN 'Sin evidencia de que opere durante un periodo'
         WHEN a.design = 'Ineffective' THEN 'El diseño no es suficiente para abordar el riesgo'
         WHEN a.operation = 'Ineffective' THEN 'El control no opera como está diseñado'
         WHEN a.operation = 'Partial' THEN 'Mitigación limitada a las desviaciones'
         WHEN a.critical_deviations THEN 'Hay desviaciones críticas: el cumplimiento no equivale a reducción del riesgo'
         ELSE 'El riesgo se está abordando de manera adecuada'
       END AS reason,
       (a.design = 'Effective' AND a.operation = 'Partial'
        AND now() <= a.assessed_at + make_interval(days => COALESCE(cfg.valid_days, 180))) AS partial_mitigation
FROM context.control c
LEFT JOIN LATERAL (
  SELECT * FROM findings.control_assessment x
  WHERE x.control_id = c.control_id
  ORDER BY x.assessed_at DESC, x.assessment_id DESC LIMIT 1
) a ON true
LEFT JOIN LATERAL (
  SELECT (value -> 'residual' ->> 'assessment_valid_days')::int AS valid_days
  FROM findings.risk_config WHERE key = 'model'
) cfg ON true;

-- Una corrección del SOC se puede revocar (el historial se conserva): el último registro decide
ALTER TABLE findings.risk_override ADD COLUMN IF NOT EXISTS revoked BOOLEAN NOT NULL DEFAULT false;

-- ===== 5. Riesgo vigente: inherente, residual y efectivo =====
--   calculated_risk = inherente (sin controles)
--   residual_risk   = después de los controles con evaluación vigente (igual al inherente si no hay controles)
--   effective_risk  = override del SOC, si no el residual, si no el inherente. Con este se mide el SLA.
CREATE VIEW findings.v_current_risk AS
SELECT f.finding_id,
       (rr.score_breakdown -> 'probability' ->> 'level')::int AS probability,
       (rr.score_breakdown -> 'impact' ->> 'level')::int      AS impact,
       (rr.score_breakdown ->> 'product')::int                AS risk_product,
       rr.score_breakdown ->> 'label'                         AS risk_label,
       rr.calculated_risk,
       rr.score_breakdown -> 'residual' ->> 'level'           AS residual_risk,
       (rr.score_breakdown -> 'residual' ->> 'product')::int  AS residual_product,
       rr.score_breakdown -> 'residual' ->> 'label'           AS residual_label,
       COALESCE(jsonb_array_length(rr.score_breakdown -> 'residual' -> 'applied'), 0) AS controls_applied,
       rr.calculated_at,
       rr.score_breakdown,
       ov.new_risk                                            AS override_risk,
       ov.reason                                              AS override_reason,
       ov.overridden_by,
       ov.overridden_at,
       COALESCE(ov.new_risk, rr.score_breakdown -> 'residual' ->> 'level', rr.calculated_risk) AS effective_risk,
       sla.sla_days,
       f.first_detected_at + make_interval(days => sla.sla_days) AS sla_due_at,
       fa.age_days                                            AS days_open,
       (fa.is_open AND fa.age_days > sla.sla_days)            AS sla_overdue
FROM findings.finding f
JOIN findings.v_finding_age fa ON fa.finding_id = f.finding_id
LEFT JOIN LATERAL (
  SELECT * FROM findings.risk_result r
  WHERE r.finding_id = f.finding_id
  ORDER BY r.calculated_at DESC, r.risk_result_id DESC LIMIT 1
) rr ON true
LEFT JOIN LATERAL (
  SELECT l.* FROM (
    SELECT * FROM findings.risk_override o
    WHERE o.finding_id = f.finding_id
    ORDER BY o.overridden_at DESC, o.override_id DESC LIMIT 1
  ) l WHERE NOT l.revoked
) ov ON true
LEFT JOIN LATERAL (
  SELECT (c.value -> 'sla_days' ->> COALESCE(ov.new_risk, rr.score_breakdown -> 'residual' ->> 'level', rr.calculated_risk))::int AS sla_days
  FROM findings.risk_config c WHERE c.key = 'model'
) sla ON true;

CREATE VIEW findings.v_remediation_metrics AS
SELECT cr.effective_risk AS risk,
       count(*) FILTER (WHERE fa.is_open)                                   AS open_findings,
       round(avg(fa.age_days) FILTER (WHERE fa.is_open), 1)                 AS avg_open_age_days,
       max(fa.age_days) FILTER (WHERE fa.is_open)                           AS oldest_open_days,
       count(*) FILTER (WHERE cr.sla_overdue)                               AS overdue,
       count(*) FILTER (WHERE f.status = 'Resolved')                        AS resolved,
       round(avg(fa.age_days) FILTER (WHERE f.status = 'Resolved'), 1)      AS mttr_days,
       round(100.0 * count(*) FILTER (WHERE f.status = 'Resolved' AND fa.age_days <= cr.sla_days)
             / NULLIF(count(*) FILTER (WHERE f.status = 'Resolved'), 0), 1) AS resolved_within_sla_pct
FROM findings.finding f
JOIN findings.v_finding_age fa ON fa.finding_id = f.finding_id
JOIN findings.v_current_risk cr ON cr.finding_id = f.finding_id
WHERE cr.effective_risk IS NOT NULL
GROUP BY cr.effective_risk
ORDER BY cr.effective_risk;
