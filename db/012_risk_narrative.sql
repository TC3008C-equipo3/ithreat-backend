-- 012_risk_narrative.sql: explicación en texto de por qué cambió la prioridad (se puede ejecutar varias veces).
-- Frases fijas que se llenan con los datos del hallazgo: no usa IA, así que nunca inventa nada.
--   v_risk_narrative.summary   : una línea para la tabla
--   v_risk_narrative.narrative : texto completo para el detalle
-- Reglas: la línea corta (summary) muestra hasta 3 causas; el texto completo (narrative) lista TODOS los factores que
-- movieron el resultado, de mayor a menor peso, y termina con la cuenta final (probabilidad x impacto -> nivel).
-- El CVSS no se cuenta como causa porque ya es el "antes" (lo que dijo el feed).

DROP VIEW IF EXISTS findings.v_risk_narrative;

CREATE VIEW findings.v_risk_narrative AS
WITH base AS (
  SELECT cr.finding_id, cr.score_breakdown AS b, cr.calculated_risk, cr.residual_risk, cr.override_risk, cr.override_reason,
         cr.overridden_by, cr.effective_risk, cr.sla_days, cr.sla_due_at, cr.sla_overdue,
         COALESCE(cr.residual_risk, cr.calculated_risk) AS analyzer_level,
         ba.asset_name, ba.environment, ba.criticality, ba.architecture, ba.internet_exposed,
         ba.kev_listed, ba.epss_score, ba.before_level, ba.cvss_score, ba.verification,
         CASE ba.environment WHEN 'PRD' THEN 'Producción' WHEN 'QAS' THEN 'Pruebas' WHEN 'DEV' THEN 'Desarrollo' END AS env_es,
         CASE ba.criticality WHEN 'Critical' THEN 'crítica' WHEN 'High' THEN 'alta' WHEN 'Medium' THEN 'media' WHEN 'Low' THEN 'baja' END AS crit_es,
         (cr.score_breakdown #>> '{probability,factors,exploitation,points}')::numeric AS p_expl,
         (cr.score_breakdown #>> '{probability,factors,exposure,points}')::numeric     AS p_expo,
         (cr.score_breakdown #>> '{probability,factors,age_open,points}')::numeric     AS p_open,
         (cr.score_breakdown #>> '{probability,factors,age_open,days}')::int           AS d_open,
         (cr.score_breakdown #>> '{probability,factors,age_public,points}')::numeric   AS p_pub,
         (cr.score_breakdown #>> '{probability,factors,age_public,days}')::int         AS d_pub,
         (cr.score_breakdown #>> '{probability,factors,verification,points}')::numeric AS p_ver,
         (cr.score_breakdown #>> '{impact,factors,criticality,points}')::numeric       AS i_crit,
         (cr.score_breakdown #>> '{impact,factors,architecture,points}')::numeric      AS i_arch,
         (cr.score_breakdown #>> '{impact,factors,environment,points}')::numeric       AS i_env
  FROM findings.v_current_risk cr
  JOIN findings.v_risk_before_after ba ON ba.finding_id = cr.finding_id
),
causes AS (
  -- ===== SUBEN =====
  SELECT finding_id, 'Sube' AS kind, 40 AS weight, 'KEV' AS tag,
         'ya se está explotando en ataques reales (KEV' || COALESCE(', EPSS ' || round(epss_score * 100) || '%', '') || ')' AS phrase
  FROM base WHERE kev_listed
  UNION ALL
  SELECT finding_id, 'Sube', 10 + p_expl * 5, 'EPSS ' || round(epss_score * 100) || '%',
         'tiene ' || round(epss_score * 100) || '% de probabilidad de ser explotada pronto (EPSS)'
  FROM base WHERE NOT kev_listed AND p_expl > 0 AND epss_score IS NOT NULL
  UNION ALL
  SELECT finding_id, 'Sube', 20 + p_expo, 'expuesto a internet', 'el activo se puede alcanzar desde internet'
  FROM base WHERE p_expo > 0
  UNION ALL
  SELECT finding_id, 'Sube', 15 + i_crit, 'criticidad ' || crit_es,
         'el activo es de criticidad ' || crit_es || CASE WHEN environment = 'PRD' THEN ' y está en producción' ELSE '' END
  FROM base WHERE i_crit > 0
  UNION ALL
  SELECT finding_id, 'Sube', 12 + i_arch, 'arquitectura crítica',
         'forma parte de ' || architecture || ', una arquitectura crítica para el negocio'
  FROM base WHERE i_arch > 0
  UNION ALL
  SELECT finding_id, 'Sube', 10 + p_open, d_open || ' días abierta', 'lleva ' || d_open || ' días abierta sin resolverse'
  FROM base WHERE p_open > 0
  UNION ALL
  SELECT finding_id, 'Sube', 5 + p_pub, 'CVE de hace ' || d_pub || ' días', 'el CVE se publicó hace ' || d_pub || ' días'
  FROM base WHERE p_pub > 0
  UNION ALL
  SELECT finding_id, 'Sube', 25, CASE WHEN verification = 'Confirmed' THEN 'confirmada por Nessus' ELSE 'versión confirmada' END,
         CASE WHEN verification = 'Confirmed' THEN 'Nessus la confirmó en el activo' ELSE 'Nessus confirmó la versión instalada' END
  FROM base WHERE p_ver > 0
  UNION ALL
  SELECT b.finding_id, 'Sube', 50, 'regla de política', 'por regla de la política (' || fl || ')'
  FROM base b, LATERAL jsonb_array_elements_text(COALESCE(b.b -> 'floors', '[]'::jsonb)) fl
  -- ===== BAJAN =====
  UNION ALL
  SELECT finding_id, 'Baja', 30 + abs(i_env) * 5, 'ambiente ' || env_es,
         'el activo está en ' || env_es || ', donde el impacto es ' || CASE environment WHEN 'DEV' THEN 'bajo' ELSE 'menor' END
  FROM base WHERE i_env < 0
  UNION ALL
  SELECT b.finding_id, 'Baja', 45, 'tope en ' || b.env_es, 'por regla de la política (' || cp || ')'
  FROM base b, LATERAL jsonb_array_elements_text(COALESCE(b.b -> 'caps', '[]'::jsonb)) cp
  UNION ALL
  SELECT b.finding_id, 'Baja', 60 + (c ->> 'levels')::int, 'control ' || (c ->> 'code'),
         'el control ' || (c ->> 'code') || ' (' || (c ->> 'name') || ') reduce '
           || CASE c ->> 'reduces' WHEN 'Probability' THEN 'la probabilidad' WHEN 'Impact' THEN 'el impacto' ELSE 'la probabilidad y el impacto' END
           || ' ' || (c ->> 'levels') || CASE WHEN (c ->> 'levels')::int = 1 THEN ' nivel' ELSE ' niveles' END
  FROM base b, LATERAL jsonb_array_elements(COALESCE(b.b -> 'residual' -> 'applied', '[]'::jsonb)) c
  UNION ALL
  SELECT b.finding_id, 'Baja', 55, 'Nessus no la detectó', 'Nessus, con credenciales, no la detectó'
  FROM base b WHERE EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(b.b -> 'notes', '[]'::jsonb)) n WHERE n LIKE 'Nessus pudo verlo%')
  UNION ALL
  SELECT finding_id, 'Baja', 12, 'sin señales de explotación',
         'no hay señales de explotación (no está en KEV' || COALESCE(', EPSS ' || round(epss_score * 100) || '%', '') || ')'
  FROM base WHERE NOT kev_listed AND COALESCE(p_expl, 0) = 0
  UNION ALL
  SELECT finding_id, 'Baja', 8, 'sin exposición a internet', 'el activo no está expuesto a internet'
  FROM base WHERE COALESCE(p_expo, 0) = 0
  UNION ALL
  SELECT finding_id, 'Baja', 6, 'criticidad ' || crit_es, 'el activo es de criticidad ' || crit_es
  FROM base WHERE COALESCE(i_crit, 0) <= 1
),
kept AS (
  -- Una "ausencia" (no está en KEV, no está expuesto...) solo explica si no hay una causa real que baje el nivel
  SELECT c.*, bool_or(weight >= 30) OVER (PARTITION BY finding_id, kind) AS has_strong FROM causes c
),
ranked AS (
  SELECT k.*, row_number() OVER (PARTITION BY finding_id, kind ORDER BY weight DESC, phrase) AS rn
  FROM kept k WHERE kind = 'Sube' OR weight >= 30 OR NOT has_strong
),
agg AS (
  SELECT d.finding_id,
         string_agg(phrase, '; ' ORDER BY rn) FILTER (WHERE kind = 'Sube' AND rn <= 3) AS up3,
         string_agg(phrase, '; ' ORDER BY rn) FILTER (WHERE kind = 'Sube' AND rn <= 2) AS up2,
         string_agg(phrase, '; ' ORDER BY rn) FILTER (WHERE kind = 'Baja' AND rn <= 3) AS down3,
         string_agg(phrase, '; ' ORDER BY rn) FILTER (WHERE kind = 'Baja' AND rn <= 2) AS down2,
         string_agg(phrase, '; ' ORDER BY rn) FILTER (WHERE kind = 'Baja' AND rn = 1 AND weight >= 30) AS strong_down,
         string_agg('  • ' || upper(left(phrase, 1)) || substr(phrase, 2), E'\n' ORDER BY rn) FILTER (WHERE kind = 'Sube') AS up_all,
         string_agg('  • ' || upper(left(phrase, 1)) || substr(phrase, 2), E'\n' ORDER BY rn) FILTER (WHERE kind = 'Baja') AS down_all,
         bool_or(kind = 'Baja' AND weight >= 30) AS has_strong_down,
         string_agg(tag, ' · ' ORDER BY rn) FILTER (WHERE kind = 'Sube' AND rn <= 3) AS up_tags,
         string_agg(tag, ' · ' ORDER BY rn) FILTER (WHERE kind = 'Baja' AND rn <= 3) AS down_tags,
         string_agg(tag, ' · ' ORDER BY rn) FILTER (WHERE kind = 'Sube' AND rn <= 2) AS up_tags2,
         string_agg(tag, ' · ' ORDER BY rn) FILTER (WHERE kind = 'Baja' AND rn <= 2) AS down_tags2
  FROM (SELECT * FROM ranked) d GROUP BY d.finding_id
),
dir AS (
  SELECT b.*, a.up3, a.up2, a.down3, a.down2, a.strong_down, a.up_all, a.down_all, a.has_strong_down, a.up_tags, a.down_tags, a.up_tags2, a.down_tags2,
         CASE WHEN b.before_level IS NULL THEN 'Sin CVSS'
              WHEN substr(b.analyzer_level, 2)::int < substr(b.before_level, 2)::int THEN 'Sube'
              WHEN substr(b.analyzer_level, 2)::int > substr(b.before_level, 2)::int THEN 'Baja' ELSE 'Igual' END AS direction
  FROM base b LEFT JOIN agg a ON a.finding_id = b.finding_id
)
SELECT d.finding_id, d.before_level AS feed_level, d.analyzer_level, d.effective_risk AS final_level, d.direction,
       -- ===== línea corta para la tabla =====
       CASE d.direction
         WHEN 'Sube'     THEN 'Subió ' || d.before_level || ' → ' || d.analyzer_level || ' · ' || COALESCE(d.up_tags, '')
         WHEN 'Baja'     THEN 'Bajó ' || d.before_level || ' → ' || d.analyzer_level || ' · ' || COALESCE(d.down_tags, '')
         WHEN 'Igual'    THEN 'Se mantiene ' || d.analyzer_level
                              || COALESCE(' · sube: ' || d.up_tags2, '') || COALESCE(' · baja: ' || d.down_tags2, '')
         ELSE 'Sin CVSS en el feed → ' || d.analyzer_level END
       || CASE WHEN d.override_risk IS NOT NULL AND d.override_risk <> d.analyzer_level THEN ' · SOC: ' || d.override_risk ELSE '' END AS summary,
       -- ===== texto completo para el detalle: todos los factores que movieron el resultado =====
       concat_ws(E'\n',
         CASE d.direction
           WHEN 'Sube'  THEN 'Subió de ' || d.before_level || ' a ' || d.analyzer_level || '.'
           WHEN 'Baja'  THEN 'Bajó de ' || d.before_level || ' a ' || d.analyzer_level || '.'
           WHEN 'Igual' THEN 'Se mantiene en ' || d.analyzer_level || ', igual que el feed.'
           ELSE 'El feed no trae CVSS; el analizador lo calificó ' || d.analyzer_level || '.' END,
         CASE WHEN d.up_all IS NOT NULL THEN 'Lo suben:' || E'\n' || d.up_all END,
         -- lo que baja: causas reales; las "ausencias" solo explican cuando el nivel bajó y no hay otra causa
         CASE WHEN d.down_all IS NOT NULL AND (d.has_strong_down OR d.direction = 'Baja')
              THEN CASE WHEN d.has_strong_down THEN 'Lo bajan:' ELSE 'Por qué baja:' END || E'\n' || d.down_all END,
         CASE WHEN d.up_all IS NULL AND (d.down_all IS NULL OR NOT (d.has_strong_down OR d.direction = 'Baja'))
              THEN 'El contexto no cambia lo que dijo el feed.' END,
         'Así queda: Probabilidad ' || (d.b #>> '{probability,name}') || ' × Impacto ' || (d.b #>> '{impact,name}')
           || ' = ' || (d.b ->> 'product') || ' → ' || (d.b ->> 'level_by_matrix')
           || CASE WHEN d.calculated_risk <> d.b ->> 'level_by_matrix' THEN ', ajustado por reglas a ' || d.calculated_risk ELSE '' END
           || CASE WHEN d.residual_risk IS NOT NULL AND d.residual_risk <> d.calculated_risk THEN ', y con controles a ' || d.residual_risk ELSE '' END || '.',
         CASE WHEN d.override_risk IS NOT NULL AND d.override_risk <> d.analyzer_level
              THEN 'El SOC (' || COALESCE(u.name, 'usuario ' || d.overridden_by) || ') cambió el nivel de ' || d.analyzer_level
                   || ' a ' || d.override_risk || ': «' || d.override_reason || '».' END,
         'Plazo: ' || d.sla_days || ' días (vence el ' || to_char(d.sla_due_at, 'YYYY-MM-DD') || ')'
           || CASE WHEN d.sla_overdue THEN ', VENCIDO.' ELSE '.' END
       ) AS narrative,
       '¿No coincides? Puedes corregir el nivel y dejar el motivo.' AS review_hint
FROM dir d
LEFT JOIN context.app_user u ON u.user_id = d.overridden_by;
