-- 011_risk_trace.sql: por qué cambió la prioridad respecto a lo que trajo el feed (se puede ejecutar varias veces).
-- Solo vistas; no cambia datos ni el modelo.
--   v_risk_trace   : una fila por etapa (Feed -> Contexto -> Reglas -> Controles -> SOC) con el nivel en cada una y por qué cambió
--   v_risk_drivers : factores que SUBEN, BAJAN o no afectan el resultado (para barras/lista en el dashboard)
--   v_risk_story   : una oración por hallazgo con el resumen en lenguaje natural

DROP VIEW IF EXISTS findings.v_risk_story;
DROP VIEW IF EXISTS findings.v_risk_drivers;
DROP VIEW IF EXISTS findings.v_risk_trace;

CREATE VIEW findings.v_risk_trace AS
WITH base AS (
  SELECT cr.finding_id, v.cve_id, v.cvss_score, v.cvss_severity AS feed_severity,
         findings.cvss_to_level(v.cvss_score) AS feed_level,
         cr.score_breakdown AS b, cr.calculated_risk, cr.residual_risk, cr.override_risk, cr.effective_risk,
         cr.override_reason
  FROM findings.v_current_risk cr
  JOIN findings.finding f ON f.finding_id = cr.finding_id
  JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id
), steps AS (
  SELECT finding_id, cve_id, 1 AS step_order, 'Feed' AS stage,
         COALESCE(feed_level, 'Sin CVSS') AS level_after,
         CASE WHEN cvss_score IS NULL THEN 'El feed no trae CVSS para este CVE'
              ELSE 'El feed (NVD) lo reporta con CVSS ' || cvss_score || ' (' || findings.cvss_label(cvss_score) || ')' END AS why
  FROM base
  UNION ALL
  SELECT finding_id, cve_id, 2, 'Contexto del activo', b ->> 'level_by_matrix',
         'Probabilidad ' || (b #>> '{probability,level}') || ' (' || (b #>> '{probability,name}') || ') x Impacto '
           || (b #>> '{impact,level}') || ' (' || (b #>> '{impact,name}') || ') = ' || (b ->> 'product') || ' -> ' || (b ->> 'label')
  FROM base
  UNION ALL
  SELECT finding_id, cve_id, 3, 'Reglas (KEV / ambiente)', calculated_risk,
         CASE WHEN jsonb_array_length(COALESCE(b -> 'floors', '[]')) + jsonb_array_length(COALESCE(b -> 'caps', '[]')) = 0
              THEN 'Ninguna regla aplicó'
              ELSE (SELECT string_agg(x, '; ') FROM (
                      SELECT jsonb_array_elements_text(COALESCE(b -> 'floors', '[]')) AS x
                      UNION ALL SELECT jsonb_array_elements_text(COALESCE(b -> 'caps', '[]'))) r) END
  FROM base
  UNION ALL
  SELECT finding_id, cve_id, 4, 'Controles', COALESCE(residual_risk, calculated_risk),
         CASE WHEN jsonb_array_length(COALESCE(b -> 'residual' -> 'applied', '[]')) > 0
              THEN (SELECT string_agg((c ->> 'code') || ' ' || (c ->> 'name') || ' (baja ' || (c ->> 'levels') || ' nivel)', '; ')
                    FROM jsonb_array_elements(b -> 'residual' -> 'applied') c)
              WHEN b -> 'residual' IS NULL OR b -> 'residual' = 'null'::jsonb THEN 'Sin controles ligados al activo'
              ELSE 'Hay controles pero ninguno califica como Efectivo, así que no reducen el riesgo' END
  FROM base
  UNION ALL
  SELECT finding_id, cve_id, 5, 'Revisión del SOC', effective_risk,
         CASE WHEN override_risk IS NULL THEN 'Sin corrección del SOC' ELSE 'El SOC lo fijó en ' || override_risk || ': ' || override_reason END
  FROM base
)
SELECT finding_id, cve_id, step_order, stage, level_before, level_after,
       (level_before IS NOT NULL AND level_before IS DISTINCT FROM level_after) AS changed,
       CASE WHEN level_before IS NULL OR level_before = 'Sin CVSS' OR level_before = level_after THEN 'Igual'
            WHEN substr(level_after, 2)::int < substr(level_before, 2)::int THEN 'Sube'
            ELSE 'Baja' END AS direction,
       why
FROM (SELECT s.*, LAG(level_after) OVER (PARTITION BY finding_id ORDER BY step_order) AS level_before FROM steps s) t;

-- Factores y su efecto. Sube = suma puntos o aplica un piso; Baja = resta puntos, aplica un tope o un control; Neutro = no pesó.
CREATE VIEW findings.v_risk_drivers AS
SELECT finding_id, section, factor, detail, points,
       CASE
         WHEN section IN ('Probabilidad', 'Impacto') AND COALESCE(points, 0) > 0 THEN 'Sube'
         WHEN section IN ('Probabilidad', 'Impacto') AND COALESCE(points, 0) < 0 THEN 'Baja'
         WHEN section = 'Reglas' AND factor = 'Piso' THEN 'Sube'
         WHEN section = 'Reglas' AND factor = 'Tope' THEN 'Baja'
         WHEN section = 'Controles' AND factor = 'Reduce el riesgo' THEN 'Baja'
         ELSE 'Neutro' END AS effect
FROM findings.v_risk_explanation
WHERE section IN ('Probabilidad', 'Impacto', 'Reglas', 'Controles')
  AND factor <> 'Resultado'
UNION ALL
-- Nessus no lo detectó con credenciales: la probabilidad baja un nivel (viene en las notas del modelo)
SELECT cr.finding_id, 'Probabilidad', 'Verificación con Nessus', n, NULL, 'Baja'
FROM findings.v_current_risk cr, LATERAL jsonb_array_elements_text(COALESCE(cr.score_breakdown -> 'notes', '[]'::jsonb)) n
WHERE n LIKE 'Nessus pudo verlo%';

-- Resumen en lenguaje natural por hallazgo: de dónde a dónde, en qué etapa cambió y qué factores pesaron
CREATE VIEW findings.v_risk_story AS
SELECT fe.finding_id, fe.cve_id,
       fe.level_after AS feed_level, cr.effective_risk AS final_level,
       CASE WHEN fe.level_after = 'Sin CVSS' THEN 'Sin CVSS'
            WHEN substr(cr.effective_risk, 2)::int < substr(fe.level_after, 2)::int THEN 'Sube'
            WHEN substr(cr.effective_risk, 2)::int > substr(fe.level_after, 2)::int THEN 'Baja' ELSE 'Igual' END AS direction,
       (CASE WHEN fe.level_after = 'Sin CVSS' THEN 'El feed no trae CVSS; el analizador lo calificó como ' || cr.effective_risk || '.'
             WHEN fe.level_after = cr.effective_risk THEN 'Se mantiene en ' || cr.effective_risk || ', igual que el feed.'
             ELSE (CASE WHEN substr(cr.effective_risk, 2)::int < substr(fe.level_after, 2)::int THEN 'Sube' ELSE 'Baja' END)
                  || ' de ' || fe.level_after || ' (feed) a ' || cr.effective_risk || '.' END)
       || COALESCE(' Cambió en: ' || (SELECT string_agg(stage || ' [' || level_before || ' -> ' || level_after || '] ' || why, ' | ' ORDER BY step_order)
                                      FROM findings.v_risk_trace t WHERE t.finding_id = fe.finding_id AND t.changed AND t.step_order > 1) || '.', '')
       || COALESCE(' Suben: ' || (SELECT string_agg(factor || CASE WHEN points IS NOT NULL THEN ' +' || points ELSE '' END, ', ' ORDER BY COALESCE(points, 99) DESC)
                                  FROM findings.v_risk_drivers d WHERE d.finding_id = fe.finding_id AND d.effect = 'Sube') || '.', '')
       || COALESCE(' Bajan: ' || (SELECT string_agg(factor || CASE WHEN points IS NOT NULL THEN ' ' || points ELSE '' END, ', ' ORDER BY COALESCE(points, 0))
                                  FROM findings.v_risk_drivers d WHERE d.finding_id = fe.finding_id AND d.effect = 'Baja') || '.', '')
       AS story
FROM findings.v_risk_trace fe
JOIN findings.v_current_risk cr ON cr.finding_id = fe.finding_id
WHERE fe.step_order = 1;
