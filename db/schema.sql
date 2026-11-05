-- =====================================================================
--  Plataforma de análisis de amenazas: esquema PostgreSQL
--  Dos schemas en una instancia: context (activos) y findings (hallazgos)
-- =====================================================================
CREATE SCHEMA IF NOT EXISTS context;
CREATE SCHEMA IF NOT EXISTS findings;
ALTER ROLE CURRENT_USER SET search_path TO findings, context, public;

CREATE OR REPLACE FUNCTION public.set_updated_at() RETURNS trigger AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- =====================================================================
--  SCHEMA context
-- =====================================================================

-- "USER" es palabra reservada en PostgreSQL, por eso se llama app_user
CREATE TABLE context.app_user (
  user_id   INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name      TEXT NOT NULL,
  email     TEXT NOT NULL UNIQUE,
  slack_id  TEXT,
  role      TEXT NOT NULL CHECK (role IN ('SOC', 'Owner', 'Custodian', 'Admin'))
);

CREATE TABLE context.architecture (
  architecture_id   INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name              TEXT NOT NULL UNIQUE,
  description       TEXT,
  business_category TEXT NOT NULL CHECK (business_category IN ('Critical', 'Support', 'Analytics')),
  cloud_provider    TEXT NOT NULL DEFAULT 'AWS',
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE context.service (
  service_id      INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name            TEXT NOT NULL,
  description     TEXT,
  architecture_id INT NOT NULL REFERENCES context.architecture ON DELETE RESTRICT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (architecture_id, name)
);

CREATE TABLE context.technology (
  technology_id     INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  code              TEXT NOT NULL UNIQUE,          -- TECH-001 del seed
  name              TEXT NOT NULL,
  version           TEXT NOT NULL,
  vendor            TEXT,
  category          TEXT,
  os_name           TEXT,
  os_version        TEXT,
  cpe               TEXT,
  cpe_products      TEXT[] NOT NULL DEFAULT '{}',  -- claves vendor:producto de NVD (las usa el Filtro 1)
  cpe_names         TEXT[] NOT NULL DEFAULT '{}',  -- CPEs exactos cuando no son de tipo "a"
  keywords          TEXT[] NOT NULL DEFAULT '{}',
  mitigation_hint   TEXT,
  advisory_template TEXT,
  version_source    TEXT NOT NULL DEFAULT 'Supuesto' CHECK (version_source IN ('Confirmado', 'Supuesto')),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE context.asset (
  asset_id         INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name             TEXT NOT NULL,
  description      TEXT,
  architecture_id  INT NOT NULL REFERENCES context.architecture ON DELETE RESTRICT,
  technology_id    INT NOT NULL REFERENCES context.technology ON DELETE RESTRICT,
  asset_type       TEXT NOT NULL,
  environment      TEXT NOT NULL,
  criticality      TEXT NOT NULL,
  owner_id         INT REFERENCES context.app_user ON DELETE SET NULL,
  custodian_id     INT REFERENCES context.app_user ON DELETE SET NULL,
  status           TEXT NOT NULL DEFAULT 'IN_USE',
  internet_exposed BOOLEAN NOT NULL DEFAULT false,
  hostname         TEXT,
  ip_address       INET,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Un activo puede servir a varios servicios (ej. RDS sirve a Viajes y a Usuarios)
CREATE TABLE context.asset_service (
  asset_service_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  asset_id         INT NOT NULL REFERENCES context.asset ON DELETE CASCADE,
  service_id       INT NOT NULL REFERENCES context.service ON DELETE CASCADE,
  is_primary       BOOLEAN NOT NULL DEFAULT false,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (asset_id, service_id)
);

CREATE TABLE context.asset_relation (
  relation_id     INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  source_asset_id INT NOT NULL REFERENCES context.asset ON DELETE CASCADE,
  target_asset_id INT NOT NULL REFERENCES context.asset ON DELETE CASCADE,
  relation_type   TEXT NOT NULL CHECK (relation_type IN ('data_flow', 'data_replication', 'ha_replica', 'network_traffic')),
  protocol_port   TEXT,
  description     TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (source_asset_id <> target_asset_id)
);

CREATE TRIGGER trg_technology_updated BEFORE UPDATE ON context.technology
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();
CREATE TRIGGER trg_asset_updated BEFORE UPDATE ON context.asset
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

CREATE INDEX idx_asset_technology ON context.asset (technology_id);

-- =====================================================================
--  SCHEMA findings
-- =====================================================================

CREATE TABLE findings.vulnerability (
  vulnerability_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  cve_id           TEXT NOT NULL UNIQUE,
  description      TEXT,
  cvss_score       NUMERIC(3,1) CHECK (cvss_score BETWEEN 0 AND 10),
  cvss_severity    TEXT,
  published_date   TIMESTAMPTZ,
  vuln_status      TEXT,                           -- estado de NVD (Analyzed, Modified, Deferred...)
  source           TEXT NOT NULL DEFAULT 'NVD',
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Separada de vulnerability porque el EPSS cambia a diario: una fila por CVE por día
CREATE TABLE findings.threat_intelligence (
  threat_intel_id  INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  vulnerability_id INT NOT NULL REFERENCES findings.vulnerability ON DELETE CASCADE,
  epss_score       NUMERIC(6,5),
  kev_listed       BOOLEAN NOT NULL DEFAULT false,
  kev_date_added   DATE,
  exploit_available BOOLEAN,
  retrieved_on     DATE NOT NULL DEFAULT current_date,
  retrieved_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (vulnerability_id, retrieved_on)
);

-- Resultado del Filtro 1 a nivel tecnología: "este CVE afecta a esta tecnología/versión".
-- Los hallazgos por activo (FINDING) se generan después, cuando existe el inventario de activos.
CREATE TABLE findings.technology_vulnerability (
  technology_id         INT NOT NULL REFERENCES context.technology ON DELETE CASCADE,
  vulnerability_id      INT NOT NULL REFERENCES findings.vulnerability ON DELETE CASCADE,
  match_type            TEXT NOT NULL CHECK (match_type IN ('cpe', 'description', 'nvd_cpe_query')),
  needs_review          BOOLEAN NOT NULL DEFAULT false,
  evidence              TEXT,
  platforms             TEXT,
  applies_to_environment TEXT,
  fixed_in              TEXT,
  mitigation            TEXT,
  vendor_advisory_url   TEXT,
  detected_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (technology_id, vulnerability_id)
);

-- Corazón operativo: une ACTIVO y VULNERABILIDAD
CREATE TABLE findings.finding (
  finding_id        BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  asset_id          INT NOT NULL REFERENCES context.asset ON DELETE CASCADE,
  vulnerability_id  INT NOT NULL REFERENCES findings.vulnerability ON DELETE RESTRICT,
  detected_by       TEXT NOT NULL CHECK (detected_by IN ('Nessus', 'Feed', 'Ambos')),
  port              INT,
  first_detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  status            TEXT NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'In progress', 'Resolved', 'False positive'))
);
CREATE UNIQUE INDEX uq_finding ON findings.finding (asset_id, vulnerability_id, COALESCE(port, 0));
CREATE INDEX idx_finding_status ON findings.finding (status);

-- Historial de cálculos de riesgo (una fila por cálculo)
CREATE TABLE findings.risk_result (
  risk_result_id  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  finding_id      BIGINT NOT NULL REFERENCES findings.finding ON DELETE CASCADE,
  calculated_risk TEXT NOT NULL CHECK (calculated_risk IN ('P1', 'P2', 'P3', 'P4')),
  score_breakdown JSONB,
  calculated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- El override es por hallazgo, no por activo: conserva la granularidad
CREATE TABLE findings.risk_override (
  override_id   BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  finding_id    BIGINT NOT NULL REFERENCES findings.finding ON DELETE CASCADE,
  previous_risk TEXT NOT NULL CHECK (previous_risk IN ('P1', 'P2', 'P3', 'P4')),
  new_risk      TEXT NOT NULL CHECK (new_risk IN ('P1', 'P2', 'P3', 'P4')),
  reason        TEXT NOT NULL,
  overridden_by INT NOT NULL REFERENCES context.app_user,
  overridden_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE findings.notification (
  notification_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  finding_id      BIGINT NOT NULL REFERENCES findings.finding ON DELETE CASCADE,
  sent_to_user_id INT NOT NULL REFERENCES context.app_user,
  channel         TEXT NOT NULL CHECK (channel IN ('Slack', 'SIEM')),
  pylon_ticket_id TEXT,
  sent_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  delivery_status TEXT
);

CREATE TABLE findings.audit_log (
  audit_id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  entity_type   TEXT NOT NULL,
  entity_id     TEXT NOT NULL,
  field_changed TEXT,
  old_value     TEXT,
  new_value     TEXT,
  changed_by    INT REFERENCES context.app_user ON DELETE SET NULL,
  changed_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_entity ON findings.audit_log (entity_type, entity_id);

-- ----- Noticias -----
CREATE TABLE findings.news_article (
  article_id   INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  title        TEXT NOT NULL,
  link         TEXT NOT NULL UNIQUE,
  description  TEXT,
  source       TEXT,
  published_at TIMESTAMPTZ,
  retrieved_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- cve_id va como texto, sin FK: la noticia puede mencionar un CVE que aún no está en vulnerability
CREATE TABLE findings.news_article_cve (
  article_id INT NOT NULL REFERENCES findings.news_article ON DELETE CASCADE,
  cve_id     TEXT NOT NULL,
  PRIMARY KEY (article_id, cve_id)
);
CREATE INDEX idx_news_cve ON findings.news_article_cve (cve_id);

-- ----- Avisos de proveedor (ALAS de Amazon Linux y AWS Security Bulletins) -----
CREATE TABLE findings.advisory (
  advisory_id       INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  source            TEXT NOT NULL CHECK (source IN ('ALAS', 'AWS_BULLETIN')),
  advisory_code     TEXT NOT NULL,                 -- ALAS2023-2026-3204, 2026-137-AWS
  platform          TEXT,                          -- AL2 / AL2023
  package           TEXT,
  title             TEXT,
  severity          TEXT,
  relevance         TEXT,                          -- alta / revisar / baja (boletines AWS)
  no_action_phrase  BOOLEAN,
  impacted_versions TEXT,
  is_livepatch      BOOLEAN NOT NULL DEFAULT false,
  published_at      TIMESTAMPTZ,
  updated_at        TIMESTAMPTZ,
  link              TEXT,
  retrieved_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (source, advisory_code)
);

CREATE TABLE findings.advisory_cve (
  advisory_id INT NOT NULL REFERENCES findings.advisory ON DELETE CASCADE,
  cve_id      TEXT NOT NULL,
  PRIMARY KEY (advisory_id, cve_id)
);
CREATE INDEX idx_advisory_cve ON findings.advisory_cve (cve_id);

CREATE TRIGGER trg_vulnerability_updated BEFORE UPDATE ON findings.vulnerability
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();
CREATE INDEX idx_vuln_cvss ON findings.vulnerability (cvss_score DESC);
CREATE INDEX idx_techvuln_vuln ON findings.technology_vulnerability (vulnerability_id);

-- =====================================================================
--  Vistas
-- =====================================================================
CREATE VIEW findings.v_latest_threat_intel AS
SELECT DISTINCT ON (vulnerability_id) *
FROM findings.threat_intelligence
ORDER BY vulnerability_id, retrieved_on DESC;

-- Equivale al CSV de knownVulns.js, pero consultable
CREATE VIEW findings.v_known_vulns AS
SELECT
  v.cve_id,
  t.name || ' ' || t.version AS technology,
  v.cvss_score,
  v.cvss_severity,
  ti.epss_score,
  COALESCE(ti.kev_listed, false) AS kev_listed,
  tv.match_type,
  tv.needs_review,
  tv.platforms,
  tv.applies_to_environment,
  tv.fixed_in,
  tv.mitigation,
  (SELECT count(*) FROM findings.advisory_cve ac WHERE ac.cve_id = v.cve_id) AS advisories,
  v.description
FROM findings.technology_vulnerability tv
JOIN context.technology t ON t.technology_id = tv.technology_id
JOIN findings.vulnerability v ON v.vulnerability_id = tv.vulnerability_id
LEFT JOIN findings.v_latest_threat_intel ti ON ti.vulnerability_id = v.vulnerability_id;