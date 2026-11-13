-- 006_risk.sql: análisis de riesgo (se puede ejecutar varias veces)
--
-- Sigue el método de la clase (ISO 31000 / NIST IR 8286): riesgo = probabilidad x impacto, escala 1 a 3.
--   Probabilidad (próximos 12 meses): 1 Baja, 2 Media, 3 Alta
--   Impacto en el objetivo de negocio: 1 Bajo, 2 Medio, 3 Alto
--   Producto: 1 Aceptable, 2 Bajo, 3 y 4 Medio, 6 Alto, 9 Inaceptable   ->   P4, P4, P3, P3, P2, P1
-- Es riesgo INHERENTE: se evalúa sin controles. La única evidencia sobre controles es lo que dijo Nessus.
--
-- Contenido:
--   1. risk_config       pesos, umbrales, SLA y reglas del modelo (editables sin tocar código)
--   2. finding.resolved_at  cuándo se cerró un hallazgo, para medir cuántos días tardó en arreglarse
--   3. v_finding_age     edad de cada hallazgo: días abierto, o días que tardó en arreglarse
--   4. v_current_risk    riesgo vigente de cada hallazgo (último cálculo + override del SOC + SLA)
--   5. v_remediation_metrics  indicadores por nivel: edad, vencidos y tiempo promedio de corrección
--   6. risk_treatment    registro del tratamiento elegido: mitigar, transferir, aceptar o evitar

-- ===== 1. Configuración del modelo =====
CREATE TABLE IF NOT EXISTS findings.risk_config (
  key         TEXT PRIMARY KEY,
  value       JSONB NOT NULL CHECK (jsonb_typeof(value) = 'object'),
  description TEXT,
  updated_by  INT REFERENCES context.app_user ON DELETE SET NULL,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_risk_config_updated ON findings.risk_config;
CREATE TRIGGER trg_risk_config_updated BEFORE UPDATE ON findings.risk_config
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_audit_risk_config ON findings.risk_config;
CREATE TRIGGER trg_audit_risk_config AFTER INSERT OR UPDATE ON findings.risk_config
  FOR EACH ROW EXECUTE FUNCTION findings.log_changes('key');

-- Cada factor suma puntos a la probabilidad o al impacto, y los puntos se convierten a nivel 1 a 3.
-- Si ya existe una versión 2 (con tus ajustes) no se toca; una versión anterior se reemplaza.
INSERT INTO findings.risk_config (key, value, description) VALUES (
  'model',
  '{
    "version": 2,
    "probability": {
      "kev": 4,
      "epss": [
        {"min": 0.5, "points": 3},
        {"min": 0.1, "points": 2},
        {"min": 0.01, "points": 1}
      ],
      "internet_exposed": 2,
      "cvss": [
        {"min": 9, "points": 2},
        {"min": 7, "points": 1}
      ],
      "age_open_days": [
        {"min": 180, "points": 3},
        {"min": 90, "points": 2},
        {"min": 30, "points": 1}
      ],
      "age_public_days": [
        {"min": 365, "points": 1}
      ],
      "verification": {"Confirmed": 1, "Version confirmed": 0.5, "Not verifiable": 0},
      "not_detected_drop": 1,
      "levels": {"high": 5, "medium": 2}
    },
    "impact": {
      "criticality": {"Critical": 3, "High": 2, "Medium": 1, "Low": 0},
      "architecture": {"Critical": 1, "Support": 0, "Analytics": 0},
      "environment": {"PRD": 0, "QAS": -1, "DEV": -2},
      "cvss": [
        {"min": 9, "points": 2},
        {"min": 7, "points": 1},
        {"min": 4, "points": 0},
        {"min": 0, "points": -1}
      ],
      "levels": {"high": 4, "medium": 3}
    },
    "matrix": {"1": "P4", "2": "P4", "3": "P3", "4": "P3", "6": "P2", "9": "P1"},
    "rules": {
      "kev_prod_exposed_min": "P1",
      "kev_prod_min": "P2",
      "kev_any_min": "P3",
      "dev_max": "P3"
    },
    "sla_days": {"P1": 7, "P2": 30, "P3": 90, "P4": 180},
    "suggested_treatment": {
      "P1": "Mitigar de inmediato: corregir, aplicar un control compensatorio o suspender la exposición mientras se corrige",
      "P2": "Mitigar con plan y fecha: corregir o restringir la exposición",
      "P3": "Mitigar en la siguiente ventana de mantenimiento, o aceptar con justificación y aprobación",
      "P4": "Aceptar con seguimiento (documentado y aprobado) o corregir en el ciclo normal de parches"
    }
  }'::jsonb,
  'Modelo de riesgo: probabilidad x impacto (1 a 3), edad, SLA y reglas. P1 es lo más urgente.'
) ON CONFLICT (key) DO UPDATE
  SET value = EXCLUDED.value, description = EXCLUDED.description
  WHERE findings.risk_config.value ->> 'version' IS DISTINCT FROM '2';

-- ===== 2. Cuándo se cerró un hallazgo =====
-- first_detected_at ya existe. Con resolved_at se mide cuántos días pasaron desde que se descubrió hasta que se arregló.
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ;

CREATE OR REPLACE FUNCTION findings.set_resolved_at() RETURNS trigger AS $$
BEGIN
  IF NEW.status IN ('Open', 'In progress') THEN
    NEW.resolved_at := NULL;                                  -- se reabrió
  ELSIF OLD.status IN ('Open', 'In progress') THEN
    NEW.resolved_at := now();                                 -- se cerró ahora
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_finding_resolved ON findings.finding;
CREATE TRIGGER trg_finding_resolved BEFORE UPDATE OF status ON findings.finding
  FOR EACH ROW EXECUTE FUNCTION findings.set_resolved_at();

-- Los que ya estaban cerrados antes de esta migración: se usa la última vez que se vieron (aproximado)
UPDATE findings.finding
SET resolved_at = COALESCE(last_seen_at, now())
WHERE status NOT IN ('Open', 'In progress') AND resolved_at IS NULL;

-- ===== 3. Edad de cada hallazgo =====
--   Abierto  -> días desde que se descubrió hasta hoy
--   Resolved -> días que tardó en arreglarse
--   "No longer applies" y "False positive" no cuentan como arreglados, por eso age_days queda vacío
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
DROP VIEW IF EXISTS findings.v_finding_age;

CREATE VIEW findings.v_finding_age AS
SELECT f.finding_id, f.asset_id, f.vulnerability_id, f.status,
       f.first_detected_at, f.resolved_at,
       (f.status IN ('Open', 'In progress')) AS is_open,
       CASE
         WHEN f.status IN ('Open', 'In progress')
           THEN floor(extract(epoch FROM now() - f.first_detected_at) / 86400)::int
         WHEN f.status = 'Resolved' AND f.resolved_at IS NOT NULL
           THEN floor(extract(epoch FROM f.resolved_at - f.first_detected_at) / 86400)::int
       END AS age_days,
       CASE WHEN v.published_date IS NOT NULL
            THEN floor(extract(epoch FROM now() - v.published_date) / 86400)::int
       END AS days_since_published
FROM findings.finding f
JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id;

-- ===== 4. Riesgo vigente por hallazgo =====
-- El override del SOC manda sobre el cálculo y se mantiene hasta que alguien registre otro.
-- El SLA depende del nivel efectivo (si el SOC cambió el nivel, aplica el SLA del nuevo).
CREATE VIEW findings.v_current_risk AS
SELECT f.finding_id,
       (rr.score_breakdown -> 'probability' ->> 'level')::int AS probability,
       (rr.score_breakdown -> 'impact' ->> 'level')::int      AS impact,
       (rr.score_breakdown ->> 'product')::int                AS risk_product,
       rr.score_breakdown ->> 'label'                         AS risk_label,
       rr.calculated_risk,
       rr.calculated_at,
       rr.score_breakdown,
       ov.new_risk                                            AS override_risk,
       ov.reason                                              AS override_reason,
       ov.overridden_by,
       ov.overridden_at,
       COALESCE(ov.new_risk, rr.calculated_risk)              AS effective_risk,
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
  SELECT * FROM findings.risk_override o
  WHERE o.finding_id = f.finding_id
  ORDER BY o.overridden_at DESC, o.override_id DESC LIMIT 1
) ov ON true
LEFT JOIN LATERAL (
  SELECT (c.value -> 'sla_days' ->> COALESCE(ov.new_risk, rr.calculated_risk))::int AS sla_days
  FROM findings.risk_config c WHERE c.key = 'model'
) sla ON true;

-- ===== 5. Indicadores de corrección por nivel de riesgo =====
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

-- ===== 6. Tratamiento del riesgo =====
-- Registro de la decisión (clase 1.2.5.2). Aceptar es una decisión consciente: exige justificación,
-- fecha de revisión y quien la aprueba.
CREATE TABLE IF NOT EXISTS findings.risk_treatment (
  treatment_id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  finding_id             BIGINT NOT NULL REFERENCES findings.finding ON DELETE CASCADE,
  strategy               TEXT NOT NULL CHECK (strategy IN ('Mitigar', 'Transferir', 'Aceptar', 'Evitar')),
  status                 TEXT NOT NULL DEFAULT 'Planned' CHECK (status IN ('Planned', 'In progress', 'Done', 'Cancelled')),
  justification          TEXT NOT NULL,
  action_plan            TEXT,
  owner_id               INT REFERENCES context.app_user ON DELETE SET NULL,
  due_date               DATE,
  expected_residual_risk TEXT CHECK (expected_residual_risk IN ('P1', 'P2', 'P3', 'P4')),
  review_date            DATE,
  approved_by            INT REFERENCES context.app_user ON DELETE SET NULL,
  approved_at            TIMESTAMPTZ,
  created_by             INT REFERENCES context.app_user ON DELETE SET NULL,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT chk_treatment_accept CHECK (
    strategy <> 'Aceptar' OR (review_date IS NOT NULL AND length(btrim(justification)) > 0)),
  CONSTRAINT chk_treatment_approval CHECK (
    (approved_by IS NULL) = (approved_at IS NULL))
);

DROP TRIGGER IF EXISTS trg_risk_treatment_updated ON findings.risk_treatment;
CREATE TRIGGER trg_risk_treatment_updated BEFORE UPDATE ON findings.risk_treatment
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE INDEX IF NOT EXISTS idx_risk_result_finding ON findings.risk_result (finding_id, calculated_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_override_finding ON findings.risk_override (finding_id, overridden_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_treatment_finding ON findings.risk_treatment (finding_id);
