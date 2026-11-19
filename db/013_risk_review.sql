-- 013_risk_review.sql: revisión del SOC ("revisé el análisis y estoy de acuerdo / en desacuerdo") (se puede ejecutar varias veces).
-- Una revisión es un registro que no se edita ni se borra: queda quién, cuándo, qué nivel veía y su comentario.
-- Si el SOC no está de acuerdo, además puede corregir el nivel (risk_override); son dos acciones distintas:
-- primero se corrige (si hace falta) y después se registra la revisión sobre el nivel que quedó.
-- Corre DESPUÉS de 008_policies.sql (usa los roles editor) y de 010 a 012.

CREATE TABLE IF NOT EXISTS findings.risk_review (
  review_id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  finding_id           BIGINT NOT NULL REFERENCES findings.finding (finding_id),
  reviewed_by          INTEGER NOT NULL REFERENCES context.app_user (user_id),
  reviewed_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  agrees               BOOLEAN NOT NULL,
  comment              TEXT,
  level_at_review      TEXT NOT NULL CHECK (level_at_review IN ('P1', 'P2', 'P3', 'P4')),  -- nivel efectivo que vio el SOC (lo llena la base)
  calculated_at_review TIMESTAMPTZ                                                          -- cálculo del analizador que vio (lo llena la base)
);
CREATE INDEX IF NOT EXISTS idx_risk_review_finding ON findings.risk_review (finding_id, reviewed_at DESC);

-- Reglas: solo rol editor, comentario obligatorio si no está de acuerdo, y la base anota qué nivel se estaba revisando
CREATE OR REPLACE FUNCTION findings.enforce_review_policy() RETURNS trigger AS $$
DECLARE
  cfg jsonb;
  cur RECORD;
BEGIN
  SELECT value INTO cfg FROM findings.risk_config WHERE key = 'model';
  IF NOT EXISTS (
    SELECT 1 FROM context.app_user u
    WHERE u.user_id = NEW.reviewed_by
      AND u.role IN (SELECT jsonb_array_elements_text(cfg -> 'roles' -> 'editor'))
  ) THEN
    RAISE EXCEPTION 'Solo un usuario con rol editor (%) puede registrar una revisión',
      (SELECT string_agg(r, ', ') FROM jsonb_array_elements_text(cfg -> 'roles' -> 'editor') r);
  END IF;
  IF NOT NEW.agrees AND length(btrim(COALESCE(NEW.comment, ''))) < 10 THEN
    RAISE EXCEPTION 'Si no estás de acuerdo, explica por qué (mínimo 10 caracteres)';
  END IF;
  SELECT cr.effective_risk,
         (SELECT max(rr.calculated_at) FROM findings.risk_result rr WHERE rr.finding_id = cr.finding_id) AS calculated_at
    INTO cur
    FROM findings.v_current_risk cr WHERE cr.finding_id = NEW.finding_id;
  IF cur.effective_risk IS NULL THEN
    RAISE EXCEPTION 'El hallazgo % no tiene riesgo calculado todavía', NEW.finding_id;
  END IF;
  NEW.level_at_review := cur.effective_risk;
  NEW.calculated_at_review := cur.calculated_at;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_review_policy ON findings.risk_review;
CREATE TRIGGER trg_review_policy BEFORE INSERT ON findings.risk_review
  FOR EACH ROW EXECUTE FUNCTION findings.enforce_review_policy();

-- Las revisiones no se editan ni se borran (es el registro de lo que el SOC validó)
CREATE OR REPLACE FUNCTION findings.block_review_changes() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'Las revisiones del SOC no se pueden modificar ni borrar; registra una nueva';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_review_immutable ON findings.risk_review;
CREATE TRIGGER trg_review_immutable BEFORE UPDATE OR DELETE ON findings.risk_review
  FOR EACH ROW EXECUTE FUNCTION findings.block_review_changes();

DROP VIEW IF EXISTS findings.v_risk_review_queue;
DROP VIEW IF EXISTS findings.v_risk_review_status;

-- Estado de revisión de cada hallazgo (última revisión)
--   Sin revisar     nadie del SOC lo ha revisado
--   De acuerdo      el SOC revisó y concuerda con el nivel
--   En desacuerdo   el SOC revisó y no concuerda (con su comentario) y todavía no corrigió el nivel
--   Corregido por el SOC   no concordó y ya cambió el nivel: la discrepancia está resuelta
--   Desactualizada  el nivel o el análisis cambió después de la última revisión: conviene revisarlo otra vez
CREATE VIEW findings.v_risk_review_status AS
SELECT cr.finding_id, cr.effective_risk AS current_level,
       rv.review_id, rv.reviewed_by, u.name AS reviewed_by_name, rv.reviewed_at, rv.agrees, rv.comment, rv.level_at_review,
       CASE WHEN rv.review_id IS NULL THEN 'Sin revisar'
            WHEN rv.level_at_review <> cr.effective_risk
              OR rv.calculated_at_review < (SELECT max(rr.calculated_at) FROM findings.risk_result rr WHERE rr.finding_id = cr.finding_id)
              THEN 'Desactualizada'
            WHEN rv.agrees THEN 'De acuerdo'
            WHEN cr.override_risk IS NOT NULL THEN 'Corregido por el SOC'
            ELSE 'En desacuerdo' END AS review_state
FROM findings.v_current_risk cr
LEFT JOIN LATERAL (
  SELECT * FROM findings.risk_review r WHERE r.finding_id = cr.finding_id ORDER BY r.reviewed_at DESC, r.review_id DESC LIMIT 1
) rv ON true
LEFT JOIN context.app_user u ON u.user_id = rv.reviewed_by;

-- Lo que el SOC debería mirar (cola de revisión humana)
CREATE VIEW findings.v_risk_review_queue AS
SELECT 'Sin revisión del SOC' AS reason, b.finding_id, b.cve_id, b.asset_name, b.environment, b.after_level AS level,
       'Es ' || b.after_level || ' y nadie del SOC ha revisado el análisis' AS detail
FROM findings.v_risk_before_after b
JOIN findings.v_risk_review_status s ON s.finding_id = b.finding_id
WHERE b.status IN ('Open', 'In progress') AND b.after_level IN ('P1', 'P2') AND s.review_state = 'Sin revisar'
UNION ALL
SELECT 'Revisión desactualizada', b.finding_id, b.cve_id, b.asset_name, b.environment, b.after_level,
       'Se revisó el ' || to_char(s.reviewed_at, 'YYYY-MM-DD') || ' en ' || s.level_at_review
         || ' y desde entonces cambió el nivel o el análisis: conviene revisarlo otra vez'
FROM findings.v_risk_before_after b
JOIN findings.v_risk_review_status s ON s.finding_id = b.finding_id
WHERE b.status IN ('Open', 'In progress') AND b.after_level IN ('P1', 'P2') AND s.review_state = 'Desactualizada'
UNION ALL
SELECT 'En desacuerdo sin resolver', b.finding_id, b.cve_id, b.asset_name, b.environment, b.after_level,
       s.reviewed_by_name || ' no estuvo de acuerdo: «' || s.comment || '». Corrige el nivel o explica por qué se queda'
FROM findings.v_risk_before_after b
JOIN findings.v_risk_review_status s ON s.finding_id = b.finding_id
WHERE b.status IN ('Open', 'In progress') AND s.review_state = 'En desacuerdo'
UNION ALL
SELECT 'Sin plan de tratamiento' AS reason, b.finding_id, b.cve_id, b.asset_name, b.environment, b.after_level AS level,
       'Es ' || b.after_level || ' y todavía no tiene un tratamiento registrado (mitigar, aceptar, transferir o evitar)' AS detail
FROM findings.v_risk_before_after b
WHERE b.status IN ('Open', 'In progress') AND b.after_level IN ('P1', 'P2')
  AND NOT EXISTS (SELECT 1 FROM findings.risk_treatment t WHERE t.finding_id = b.finding_id AND t.status <> 'Cancelled')
UNION ALL
SELECT 'KEV sin confirmar en el escaneo', b.finding_id, b.cve_id, b.asset_name, b.environment, b.after_level,
       'Está en KEV pero Nessus (con credenciales) no lo detectó: el piso de KEV no se aplicó. Confirmar que de verdad está corregido'
FROM findings.v_risk_before_after b
WHERE b.status IN ('Open', 'In progress') AND b.kev_listed AND b.verification = 'Not detected'
UNION ALL
SELECT 'Coincidencia por texto sin revisar', NULL::bigint, v.cve_id, a.name, a.environment, NULL,
       'NVD no trae CPE y el CVE coincide por palabras clave con ' || t.name || ' ' || t.version || '. Confirmar si aplica; mientras tanto no genera hallazgo'
FROM findings.technology_vulnerability tv
JOIN context.technology t ON t.technology_id = tv.technology_id
JOIN findings.vulnerability v ON v.vulnerability_id = tv.vulnerability_id
JOIN context.asset a ON a.technology_id = t.technology_id AND a.status = 'IN_USE'
WHERE tv.needs_review AND tv.match_type = 'description';
