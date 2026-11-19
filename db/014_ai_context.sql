-- 014_ai_context.sql: completa el contexto que lee la IA (se puede ejecutar varias veces)
--
-- findings.v_finding_context (009) ya traía activo, vulnerabilidad, amenaza, riesgo, remediación y avisos.
-- Esta migración lo reemplaza por la misma vista (mismas columnas: finding_id, context) y le agrega:
--   * news         noticias que mencionan el CVE (las 5 más recientes)
--   * explanation  el texto "por qué cambió el nivel" (v_risk_narrative: summary, narrative, niveles antes/después)
--   * review       estado de la revisión del SOC (De acuerdo / En desacuerdo / ...) y su comentario
--   * contacts     dueño, custodio o SOC del activo (a quién se le avisa)
-- Los avisos de proveedor se amplían con el paquete, la plataforma y la relevancia.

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
    'contacts', COALESCE(ct.items, '[]'::jsonb),
    'vulnerability', jsonb_build_object('cve', v.cve_id, 'description', left(v.description, 700),
                                        'cvss', v.cvss_score, 'severity', v.cvss_severity),
    'threat', jsonb_build_object('kev_listed', COALESCE(ti.kev_listed, false), 'kev_date_added', ti.kev_date_added,
                                 'epss', ti.epss_score),
    'risk', jsonb_build_object('level', cr.effective_risk, 'calculated', cr.calculated_risk, 'residual', cr.residual_risk,
                               'override', cr.override_risk, 'override_reason', cr.override_reason,
                               'sla_days', cr.sla_days, 'due_at', cr.sla_due_at, 'days_open', cr.days_open,
                               'overdue', cr.sla_overdue, 'breakdown', cr.score_breakdown),
    'explanation', jsonb_build_object('feed_level', n.feed_level, 'final_level', n.final_level, 'direction', n.direction,
                                      'summary', n.summary, 'narrative', n.narrative),
    'review', jsonb_build_object('state', rs.review_state, 'reviewed_by', rs.reviewed_by_name, 'reviewed_at', rs.reviewed_at,
                                 'agrees', rs.agrees, 'comment', rs.comment),
    'remediation', jsonb_build_object('solution', f.solution, 'fixed_in', tv.fixed_in, 'mitigation', tv.mitigation,
                                      'vendor_advisory_url', tv.vendor_advisory_url,
                                      'nessus_evidence', left(f.evidence, 400)),
    'advisories', COALESCE(adv.items, '[]'::jsonb),
    'news', COALESCE(nw.items, '[]'::jsonb)
  ) AS context
FROM findings.finding f
JOIN context.asset a ON a.asset_id = f.asset_id
JOIN context.architecture ar ON ar.architecture_id = a.architecture_id
JOIN context.technology t ON t.technology_id = a.technology_id
JOIN findings.vulnerability v ON v.vulnerability_id = f.vulnerability_id
JOIN findings.v_current_risk cr ON cr.finding_id = f.finding_id
LEFT JOIN findings.v_latest_threat_intel ti ON ti.vulnerability_id = f.vulnerability_id
LEFT JOIN findings.technology_vulnerability tv ON tv.technology_id = a.technology_id AND tv.vulnerability_id = f.vulnerability_id
LEFT JOIN findings.v_risk_narrative n ON n.finding_id = f.finding_id
LEFT JOIN findings.v_risk_review_status rs ON rs.finding_id = f.finding_id
LEFT JOIN LATERAL (
  SELECT jsonb_agg(jsonb_build_object('role', k.contact_role, 'name', k.user_name, 'slack_id', k.slack_id)) AS items
  FROM findings.v_asset_contacts k WHERE k.asset_id = f.asset_id
) ct ON true
LEFT JOIN LATERAL (
  SELECT jsonb_agg(jsonb_build_object('source', ad.source, 'code', ad.advisory_code, 'title', ad.title, 'platform', ad.platform,
                                      'package', ad.package, 'severity', ad.severity, 'relevance', ad.relevance,
                                      'no_action_phrase', ad.no_action_phrase, 'link', ad.link)) AS items
  FROM findings.advisory_cve ac
  JOIN findings.advisory ad ON ad.advisory_id = ac.advisory_id
  WHERE ac.cve_id = v.cve_id
) adv ON true
LEFT JOIN LATERAL (
  SELECT jsonb_agg(jsonb_build_object('title', x.title, 'source', x.source, 'published_at', x.published_at, 'link', x.link)
                   ORDER BY x.published_at DESC NULLS LAST) AS items
  FROM (
    SELECT na.title, na.source, na.published_at, na.link
    FROM findings.news_article_cve nc
    JOIN findings.news_article na ON na.article_id = nc.article_id
    WHERE nc.cve_id = v.cve_id
    ORDER BY na.published_at DESC NULLS LAST LIMIT 5
  ) x
) nw ON true;