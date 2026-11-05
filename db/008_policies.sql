-- 008_policies.sql: reglas de aceptación de riesgo, roles y overrides (se puede ejecutar varias veces)
-- Corre DESPUÉS de 006_risk.sql y 007_controls.sql.
--
-- Decisiones del equipo:
--   * Solo se aceptan riesgos P3 y P4. P1 y P2 solo se mitigan, transfieren o evitan.
--   * Toda aceptación se revisa: P3 a más tardar en 90 días, P4 en 180.
--   * Solo el rol editor (SOC o Admin) aprueba aceptaciones y hace overrides, siempre con justificación.
--   * Dos tipos de usuario: editor (SOC, Admin) y solo lectura (Viewer, Owner, Custodian).
-- Las reglas viven en la base, así que ninguna pantalla ni API puede saltárselas.

-- ===== 1. Rol de solo lectura =====
ALTER TABLE context.app_user DROP CONSTRAINT IF EXISTS app_user_role_check;
ALTER TABLE context.app_user ADD CONSTRAINT app_user_role_check
  CHECK (role IN ('SOC', 'Owner', 'Custodian', 'Admin', 'Viewer'));

-- ===== 2. Parámetros (se agregan sin tocar lo que ya ajustaste) =====
UPDATE findings.risk_config
SET value = jsonb_set(value, '{acceptance}',
      '{"acceptable_levels": ["P3", "P4"], "max_review_days": {"P3": 90, "P4": 180}}'::jsonb, true)
WHERE key = 'model' AND NOT (value ? 'acceptance');

UPDATE findings.risk_config
SET value = jsonb_set(value, '{roles}', '{"editor": ["SOC", "Admin"]}'::jsonb, true)
WHERE key = 'model' AND NOT (value ? 'roles');

-- ===== 3. Reglas de los tratamientos =====
CREATE OR REPLACE FUNCTION findings.enforce_treatment_policy() RETURNS trigger AS $$
DECLARE
  cfg   jsonb;
  lvl   text;
  max_d int;
BEGIN
  SELECT value INTO cfg FROM findings.risk_config WHERE key = 'model';

  -- Solo un editor aprueba
  IF NEW.approved_by IS NOT NULL AND (TG_OP = 'INSERT' OR NEW.approved_by IS DISTINCT FROM OLD.approved_by) THEN
    IF NOT EXISTS (
      SELECT 1 FROM context.app_user u
      WHERE u.user_id = NEW.approved_by
        AND u.role IN (SELECT jsonb_array_elements_text(cfg -> 'roles' -> 'editor'))
    ) THEN
      RAISE EXCEPTION 'Solo un usuario con rol editor (%) puede aprobar un tratamiento',
        (SELECT string_agg(r, ', ') FROM jsonb_array_elements_text(cfg -> 'roles' -> 'editor') r);
    END IF;
  END IF;

  -- Reglas de la aceptación
  IF NEW.strategy = 'Aceptar' AND NEW.status <> 'Cancelled'
     AND (TG_OP = 'INSERT' OR OLD.strategy IS DISTINCT FROM NEW.strategy OR OLD.status IS DISTINCT FROM NEW.status
          OR OLD.review_date IS DISTINCT FROM NEW.review_date OR OLD.finding_id IS DISTINCT FROM NEW.finding_id) THEN
    SELECT effective_risk INTO lvl FROM findings.v_current_risk WHERE finding_id = NEW.finding_id;
    IF lvl IS NULL THEN
      RAISE EXCEPTION 'El hallazgo % todavía no tiene riesgo calculado: corre npm run db:risk antes de aceptarlo', NEW.finding_id;
    END IF;
    IF NOT ((cfg -> 'acceptance' -> 'acceptable_levels') ? lvl) THEN
      RAISE EXCEPTION 'No se puede aceptar un hallazgo %: solo se aceptan %. Debe mitigarse, transferirse o evitarse',
        lvl, (SELECT string_agg(l, ' y ') FROM jsonb_array_elements_text(cfg -> 'acceptance' -> 'acceptable_levels') l);
    END IF;
    max_d := (cfg -> 'acceptance' -> 'max_review_days' ->> lvl)::int;
    IF max_d IS NOT NULL AND NEW.review_date > current_date + max_d THEN
      RAISE EXCEPTION 'La aceptación de un hallazgo % debe revisarse en máximo % días (como tarde el %)',
        lvl, max_d, current_date + max_d;
    END IF;
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_treatment_policy ON findings.risk_treatment;
CREATE TRIGGER trg_treatment_policy BEFORE INSERT OR UPDATE ON findings.risk_treatment
  FOR EACH ROW EXECUTE FUNCTION findings.enforce_treatment_policy();

-- ===== 4. Reglas de los overrides =====
CREATE OR REPLACE FUNCTION findings.enforce_override_policy() RETURNS trigger AS $$
DECLARE
  cfg jsonb;
BEGIN
  SELECT value INTO cfg FROM findings.risk_config WHERE key = 'model';
  IF NOT EXISTS (
    SELECT 1 FROM context.app_user u
    WHERE u.user_id = NEW.overridden_by
      AND u.role IN (SELECT jsonb_array_elements_text(cfg -> 'roles' -> 'editor'))
  ) THEN
    RAISE EXCEPTION 'Solo un usuario con rol editor (%) puede cambiar el nivel de riesgo',
      (SELECT string_agg(r, ', ') FROM jsonb_array_elements_text(cfg -> 'roles' -> 'editor') r);
  END IF;
  IF length(btrim(COALESCE(NEW.reason, ''))) < 10 THEN
    RAISE EXCEPTION 'El cambio de nivel necesita una justificación (mínimo 10 caracteres)';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_override_policy ON findings.risk_override;
CREATE TRIGGER trg_override_policy BEFORE INSERT ON findings.risk_override
  FOR EACH ROW EXECUTE FUNCTION findings.enforce_override_policy();

-- ===== 5. Riesgos aceptados que hay que vigilar =====
--   review_overdue  ya pasó la fecha de revisión
--   no_longer_valid el riesgo subió (por edad, KEV, etc.) a un nivel que ya no se puede aceptar
DROP VIEW IF EXISTS findings.v_accepted_risks;
CREATE VIEW findings.v_accepted_risks AS
SELECT t.treatment_id, t.finding_id, cr.effective_risk, t.justification, t.review_date,
       t.approved_by, t.approved_at, t.status,
       (t.review_date < current_date)                                                  AS review_overdue,
       NOT COALESCE((cfg.value -> 'acceptance' -> 'acceptable_levels') ? cr.effective_risk, false) AS no_longer_valid,
       (t.approved_by IS NULL)                                                         AS pending_approval
FROM findings.risk_treatment t
JOIN findings.finding f ON f.finding_id = t.finding_id AND f.status IN ('Open', 'In progress')
JOIN findings.v_current_risk cr ON cr.finding_id = t.finding_id
LEFT JOIN findings.risk_config cfg ON cfg.key = 'model'
WHERE t.strategy = 'Aceptar' AND t.status <> 'Cancelled';