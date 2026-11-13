-- 010_risk_views.sql: datos para gráficas "antes y después", explicación del riesgo y revisión del SOC
-- (se puede ejecutar varias veces). Solo crea funciones y vistas: no cambia datos ni el modelo de riesgo.
--
--   ANTES   = lo que diría un feed sin contexto: la severidad CVSS de la vulnerabilidad (9+ crítica, 7+ alta, 4+ media, menos baja),
--             expresada como el nivel P que tendría si solo se usara eso (crítica = P1 ... baja = P4).
--   DESPUÉS = el nivel efectivo que calcula el analizador de riesgo con el contexto del activo
--             (probabilidad x impacto, ambiente, exposición, KEV, EPSS, Nessus, controles) y, si el SOC lo corrigió, su corrección.
--
-- Ambiente del activo: PRD = Alta, QAS (pruebas) = Media, DEV = Baja. Ya pesa en el impacto del modelo
-- (puntos 0, -1 y -2 en risk_config -> impact.environment) y DEV nunca pasa de P3.

DROP VIEW IF EXISTS findings.v_risk_review_queue CASCADE;
DROP VIEW IF EXISTS findings.v_override_log CASCADE;
DROP VIEW IF EXISTS findings.v_risk_explanation CASCADE;
DROP VIEW IF EXISTS findings.v_risk_history CASCADE;
DROP VIEW IF EXISTS findings.v_risk_matrix CASCADE;
DROP VIEW IF EXISTS findings.v_risk_distribution CASCADE;
DROP VIEW IF EXISTS findings.v_risk_before_after CASCADE;

CREATE OR REPLACE FUNCTION findings.cvss_to_level(score numeric) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN score IS NULL THEN NULL WHEN score >= 9 THEN 'P1' WHEN score >= 7 THEN 'P2' WHEN score >= 4 THEN 'P3' ELSE 'P4' END
$$;

CREATE OR REPLACE FUNCTION findings.cvss_label(score numeric) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN score IS NULL THEN 'Sin CVSS' WHEN score >= 9 THEN 'Crítica' WHEN score >= 7 THEN 'Alta' WHEN score >= 4 THEN 'Media' ELSE 'Baja' END
$$;

-- Un renglón por hallazgo: antes, después y todo el contexto para graficar
CREATE VIEW findings.v_risk_before_after AS
SELECT f.finding_id, f.status, f.detected_by,
       a.asset_id, a.name AS asset_name, a.environment,
       CASE a.environment WHEN 'PRD' THEN 'Alta' WHEN 'QAS' THEN 'Media' WHEN 'DEV' THEN 'Baja' END AS environment_level,
       a.criticality, a.internet_exposed, ar.name AS architecture,
       v.cve_id, v.cvss_score,
       findings.cvss_label(v.cvss_score)    AS cvss_severity,
       findings.cvss_to_level(v.cvss_score) AS before_level,
       cr.calculated_risk                   AS calculated_level,
       cr.residual_risk                     AS residual_level,
       cr.effective_risk                    AS after_level,
       (cr.override_risk IS NOT NULL)       AS override_applied,
       cr.probability, cr.impact, cr.risk_product,
       COALESCE(ti.kev_listed, false)       AS kev_listed,
       ti.epss_score,
       f.verification,
       cr.days_open, cr.sla_overdue, cr.calculated_at,
       -- niveles que se movió: positivo = más urgente que con solo CVSS, negativo = menos urgente
       CASE WHEN v.cvss_score IS NULL THEN NULL
            ELSE substr(findings.cvss_to_level(v.cvss_score), 2)::int - substr(cr.effective_risk, 2)::int END AS levels_moved,
       CASE WHEN v.cvss_score IS NULL THEN 'Sin CVSS'
            WHEN substr(findings.cvss_to_level(v.cvss_score), 2)::int > substr(cr.effective_risk, 2)::int THEN 'Sube'
            WHEN substr(findings.cvss_to_level(v.cvss_score), 2)::int < substr(cr.effective_risk, 2)::int THEN 'Baja'
            ELSE 'Igual' END AS direction
FROM findings.finding f
JOIN findings.v_current_risk cr ON cr.finding_id = f.finding_id
JOIN context.asset a ON a.asset_id = f.asset_id
JOIN context.architecture ar ON ar.architecture_id = a.architecture_id
JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id
LEFT JOIN findings.v_latest_threat_intel ti ON ti.vulnerability_id = f.vulnerability_id;

-- Cuántos hallazgos abiertos hay en cada nivel, en cada etapa (formato largo: listo para barras apiladas)
CREATE VIEW findings.v_risk_distribution AS
SELECT stage, stage_order, level, count(*)::int AS findings
FROM (
  SELECT '1. Antes (solo CVSS)' AS stage, 1 AS stage_order, COALESCE(before_level, 'Sin CVSS') AS level
  FROM findings.v_risk_before_after WHERE status IN ('Open', 'In progress')
  UNION ALL
  SELECT '2. Calculado (con contexto)', 2, calculated_level
  FROM findings.v_risk_before_after WHERE status IN ('Open', 'In progress')
  UNION ALL
  SELECT '3. Residual (con controles)', 3, COALESCE(residual_level, calculated_level)
  FROM findings.v_risk_before_after WHERE status IN ('Open', 'In progress')
  UNION ALL
  SELECT '4. Después (efectivo)', 4, after_level
  FROM findings.v_risk_before_after WHERE status IN ('Open', 'In progress')
) x
GROUP BY stage, stage_order, level;

-- De dónde viene cada nivel final (para un mapa de calor o un diagrama de flujo)
CREATE VIEW findings.v_risk_matrix AS
SELECT COALESCE(before_level, 'Sin CVSS') AS before_level, after_level, count(*)::int AS findings
FROM findings.v_risk_before_after
WHERE status IN ('Open', 'In progress')
GROUP BY 1, 2;

-- Cómo ha cambiado el nivel de cada hallazgo en el tiempo (una fila por cálculo guardado)
CREATE VIEW findings.v_risk_history AS
SELECT x.*,
       CASE WHEN x.previous_level IS NULL THEN 'Primer cálculo'
            WHEN substr(x.level_at_time, 2)::int < substr(x.previous_level, 2)::int THEN 'Sube'
            WHEN substr(x.level_at_time, 2)::int > substr(x.previous_level, 2)::int THEN 'Baja'
            ELSE 'Igual' END AS change
FROM (
  SELECT rr.risk_result_id, rr.finding_id, v.cve_id, a.name AS asset_name, a.environment, rr.calculated_at,
         rr.calculated_risk,
         rr.score_breakdown -> 'residual' ->> 'level' AS residual_level,
         COALESCE(rr.score_breakdown -> 'residual' ->> 'level', rr.calculated_risk) AS level_at_time,
         (rr.score_breakdown -> 'probability' ->> 'level')::int AS probability,
         (rr.score_breakdown -> 'impact' ->> 'level')::int AS impact,
         (rr.score_breakdown ->> 'product')::int AS risk_product,
         LAG(COALESCE(rr.score_breakdown -> 'residual' ->> 'level', rr.calculated_risk))
           OVER (PARTITION BY rr.finding_id ORDER BY rr.calculated_at, rr.risk_result_id) AS previous_level
  FROM findings.risk_result rr
  JOIN findings.finding f ON f.finding_id = rr.finding_id
  JOIN context.asset a ON a.asset_id = f.asset_id
  JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id
) x;

-- Cómo llegó el analizador a su resultado, paso por paso (una fila por factor). Es lo que el SOC necesita leer.
CREATE VIEW findings.v_risk_explanation AS
SELECT finding_id, step_order, section, factor, detail, points FROM (
  -- Probabilidad
  SELECT cr.finding_id, 10 AS step_order, 'Probabilidad' AS section, 'Explotación' AS factor,
         CASE WHEN (b #>> '{probability,factors,exploitation,kev}')::boolean THEN 'Está en la lista CISA KEV (ya se explota en ataques reales)' ELSE 'No está en CISA KEV' END
           || '; EPSS ' || COALESCE(b #>> '{probability,factors,exploitation,epss}', 'sin dato') AS detail,
         (b #>> '{probability,factors,exploitation,points}')::numeric AS points
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 11, 'Probabilidad', 'Exposición',
         CASE WHEN (b #>> '{probability,factors,exposure,internet_exposed}')::boolean THEN 'El activo se alcanza desde internet' ELSE 'El activo no está expuesto a internet' END,
         (b #>> '{probability,factors,exposure,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 12, 'Probabilidad', 'Facilidad técnica (CVSS)',
         'CVSS ' || COALESCE(b #>> '{probability,factors,cvss,value}', 'sin dato'),
         (b #>> '{probability,factors,cvss,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 13, 'Probabilidad', 'Tiempo abierto',
         COALESCE(b #>> '{probability,factors,age_open,days}', '0') || ' días abierta',
         (b #>> '{probability,factors,age_open,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 14, 'Probabilidad', 'Antigüedad del CVE',
         COALESCE((b #>> '{probability,factors,age_public,days}') || ' días desde su publicación', 'Sin fecha de publicación'),
         (b #>> '{probability,factors,age_public,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 15, 'Probabilidad', 'Verificación con Nessus',
         COALESCE(b #>> '{probability,factors,verification,value}', 'Not verifiable'),
         (b #>> '{probability,factors,verification,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 19, 'Probabilidad', 'Resultado',
         'Probabilidad nivel ' || (b #>> '{probability,level}') || ' (' || (b #>> '{probability,name}') || ')',
         (b #>> '{probability,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  -- Impacto
  UNION ALL
  SELECT cr.finding_id, 20, 'Impacto', 'Criticidad del activo', b #>> '{impact,factors,criticality,value}',
         (b #>> '{impact,factors,criticality,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 21, 'Impacto', 'Arquitectura', b #>> '{impact,factors,architecture,value}',
         (b #>> '{impact,factors,architecture,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 22, 'Impacto', 'Ambiente',
         (b #>> '{impact,factors,environment,value}') || ' (importancia '
           || CASE b #>> '{impact,factors,environment,value}' WHEN 'PRD' THEN 'alta' WHEN 'QAS' THEN 'media' WHEN 'DEV' THEN 'baja' ELSE 'sin dato' END || ')',
         (b #>> '{impact,factors,environment,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 23, 'Impacto', 'Gravedad técnica (CVSS)',
         'CVSS ' || COALESCE(b #>> '{impact,factors,cvss,value}', 'sin dato'),
         (b #>> '{impact,factors,cvss,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 29, 'Impacto', 'Resultado',
         'Impacto nivel ' || (b #>> '{impact,level}') || ' (' || (b #>> '{impact,name}') || ')',
         (b #>> '{impact,points}')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  -- Matriz, pisos y topes
  UNION ALL
  SELECT cr.finding_id, 30, 'Matriz', 'Probabilidad x impacto',
         (b #>> '{probability,level}') || ' x ' || (b #>> '{impact,level}') || ' = ' || (b ->> 'product')
           || ' -> ' || (b ->> 'level_by_matrix') || ' (' || (b ->> 'label') || ')',
         (b ->> 'product')::numeric
  FROM findings.v_current_risk cr, LATERAL (SELECT cr.score_breakdown AS b) q
  UNION ALL
  SELECT cr.finding_id, 31, 'Reglas', 'Piso', fl, NULL
  FROM findings.v_current_risk cr, LATERAL jsonb_array_elements_text(COALESCE(cr.score_breakdown -> 'floors', '[]'::jsonb)) fl
  UNION ALL
  SELECT cr.finding_id, 32, 'Reglas', 'Tope', cp, NULL
  FROM findings.v_current_risk cr, LATERAL jsonb_array_elements_text(COALESCE(cr.score_breakdown -> 'caps', '[]'::jsonb)) cp
  -- Controles
  UNION ALL
  SELECT cr.finding_id, 40, 'Controles', 'Reduce el riesgo',
         (c ->> 'code') || ' ' || (c ->> 'name') || ': baja ' || (c ->> 'levels') || ' nivel(es) de ' || (c ->> 'reduces'),
         (c ->> 'levels')::numeric
  FROM findings.v_current_risk cr, LATERAL jsonb_array_elements(COALESCE(cr.score_breakdown -> 'residual' -> 'applied', '[]'::jsonb)) c
  UNION ALL
  SELECT cr.finding_id, 41, 'Controles', 'No cuenta',
         (c ->> 'code') || ' ' || (c ->> 'name') || ': ' || COALESCE(c ->> 'rating', '') || ' (' || COALESCE(c ->> 'reason', '') || ')', 0
  FROM findings.v_current_risk cr, LATERAL jsonb_array_elements(COALESCE(cr.score_breakdown -> 'residual' -> 'ignored', '[]'::jsonb)) c
  -- Corrección del SOC
  UNION ALL
  SELECT cr.finding_id, 50, 'Revisión humana', 'Corrección del SOC',
         'Cambió de ' || COALESCE(cr.residual_risk, cr.calculated_risk) || ' a ' || cr.override_risk || '. Motivo: ' || cr.override_reason
           || ' (' || COALESCE(u.name, 'usuario ' || cr.overridden_by) || ', ' || to_char(cr.overridden_at, 'YYYY-MM-DD') || ')', NULL
  FROM findings.v_current_risk cr
  LEFT JOIN context.app_user u ON u.user_id = cr.overridden_by
  WHERE cr.override_risk IS NOT NULL
  -- Resultado final
  UNION ALL
  SELECT cr.finding_id, 60, 'Resultado', 'Nivel efectivo y plazo',
         cr.effective_risk || ': ' || cr.sla_days || ' días para resolverlo; vence el ' || to_char(cr.sla_due_at, 'YYYY-MM-DD')
           || CASE WHEN cr.sla_overdue THEN ' (VENCIDO)' ELSE '' END, cr.sla_days
  FROM findings.v_current_risk cr
) e;

-- Todas las correcciones que ha hecho el SOC (quién, cuándo y por qué)
CREATE VIEW findings.v_override_log AS
SELECT o.override_id, o.finding_id, v.cve_id, a.name AS asset_name, a.environment,
       o.previous_risk, o.new_risk,
       CASE WHEN o.revoked THEN 'Revocada'
            WHEN substr(o.new_risk, 2)::int < substr(o.previous_risk, 2)::int THEN 'Sube'
            WHEN substr(o.new_risk, 2)::int > substr(o.previous_risk, 2)::int THEN 'Baja' ELSE 'Igual' END AS direction,
       o.revoked,
       o.reason, u.name AS overridden_by, o.overridden_at,
       (o.override_id = (SELECT max(o2.override_id) FROM findings.risk_override o2 WHERE o2.finding_id = o.finding_id)) AS is_current
FROM findings.risk_override o
JOIN findings.finding f ON f.finding_id = o.finding_id
JOIN context.asset a ON a.asset_id = f.asset_id
JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id
LEFT JOIN context.app_user u ON u.user_id = o.overridden_by;

-- Lo que el SOC debería mirar (cola de revisión humana)
CREATE VIEW findings.v_risk_review_queue AS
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
