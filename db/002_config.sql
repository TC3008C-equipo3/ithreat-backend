-- 002_config.sql: configuracion editable desde la app + soporte para editar activos

-- ===== 1. Fuentes de datos configurables =====
CREATE TABLE IF NOT EXISTS findings.feed_source (
  feed_source_id    INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  code              TEXT NOT NULL UNIQUE,
  name              TEXT NOT NULL,
  source_type       TEXT NOT NULL CHECK (source_type IN ('NVD','KEV','EPSS','RSS','ALAS','AWS_BULLETIN','NESSUS')),
  url               TEXT,
  enabled           BOOLEAN NOT NULL DEFAULT true,
  frequency_minutes INT NOT NULL DEFAULT 360 CHECK (frequency_minutes BETWEEN 15 AND 10080),
  filters           JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(filters) = 'object'),
  last_run_at       TIMESTAMPTZ,
  last_success_at   TIMESTAMPTZ,
  last_status       TEXT,
  last_error        TEXT,
  last_count        INT,
  updated_by        INT REFERENCES context.app_user ON DELETE SET NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

DROP TRIGGER IF EXISTS trg_feed_source_updated ON findings.feed_source;
CREATE TRIGGER trg_feed_source_updated BEFORE UPDATE ON findings.feed_source
  FOR EACH ROW EXECUTE FUNCTION public.set_updated_at();

INSERT INTO findings.feed_source (code, name, source_type, url, enabled, frequency_minutes, filters) VALUES
  ('nvd', 'NVD (CVEs)', 'NVD', NULL, true, 360, '{}'),
  ('kev', 'CISA KEV', 'KEV', NULL, true, 360, '{}'),
  ('rss-news', 'Noticias de seguridad (RSS)', 'RSS', NULL, true, 360, '{}'),
  ('alas-al2023', 'Amazon Linux 2023 (ALAS)', 'ALAS', 'https://alas.aws.amazon.com/AL2023/alas.rss', true, 720,
   '{"min_severities":["critical","important"],"watch_packages":["kernel*","containerd","runc","docker","openssl*","amazon-ssm-agent","systemd*","glibc*","curl","libcurl*"],"include_livepatch":false,"window_hours":2160}'),
  ('alas-al2', 'Amazon Linux 2 (ALAS)', 'ALAS', 'https://alas.aws.amazon.com/AL2/alas.rss', true, 720,
   '{"min_severities":["critical","important"],"watch_packages":["kernel*","containerd","runc","docker","openssl*","amazon-ssm-agent","systemd*","glibc*","curl","libcurl*"],"include_livepatch":false,"window_hours":2160}'),
  ('aws-bulletins', 'AWS Security Bulletins', 'AWS_BULLETIN', 'https://aws.amazon.com/security/security-bulletins/feed/', true, 720,
   '{"strong_keywords":["EKS","VPC CNI","ElastiCache","Redis","MSK","Kafka","RDS","PostgreSQL","CloudFront","WAF","Route 53","Elastic Load Balancing","Application Load Balancer","Cognito","Systems Manager","SSM","Linux kernel","nginx","Node.js"],"weak_keywords":["EC2","Lambda","S3","EFS","CSI","Aurora","Fargate","Kubernetes"]}')
ON CONFLICT (code) DO NOTHING;

-- ===== 2. Activos: reglas para que la app pueda editarlos sin dejar datos invalidos =====
ALTER TABLE context.asset ADD COLUMN IF NOT EXISTS updated_by INT REFERENCES context.app_user ON DELETE SET NULL;

ALTER TABLE context.asset DROP CONSTRAINT IF EXISTS chk_asset_status;
ALTER TABLE context.asset ADD CONSTRAINT chk_asset_status CHECK (status IN ('IN_USE','RETIRED'));
ALTER TABLE context.asset DROP CONSTRAINT IF EXISTS chk_asset_criticality;
ALTER TABLE context.asset ADD CONSTRAINT chk_asset_criticality CHECK (criticality IN ('Critical','High','Medium','Low'));
ALTER TABLE context.asset DROP CONSTRAINT IF EXISTS chk_asset_environment;
ALTER TABLE context.asset ADD CONSTRAINT chk_asset_environment CHECK (environment IN ('PRD','QAS','DEV'));

-- Una version = una fila de technology (evita CVEs obsoletos al cambiar de version)
CREATE UNIQUE INDEX IF NOT EXISTS uq_technology_name_version ON context.technology (lower(name), version);

-- ===== 3. Hallazgos: estado nuevo para los que dejan de aplicar =====
ALTER TABLE findings.finding DROP CONSTRAINT IF EXISTS finding_status_check;
ALTER TABLE findings.finding DROP CONSTRAINT IF EXISTS chk_finding_status;
ALTER TABLE findings.finding ADD CONSTRAINT chk_finding_status
  CHECK (status IN ('Open','In progress','Resolved','False positive','No longer applies'));

-- ===== 4. Auditoria automatica de cambios =====
-- El backend debe ejecutar SET LOCAL app.user_id = <id> al inicio de cada transaccion de la app
CREATE OR REPLACE FUNCTION findings.log_changes() RETURNS trigger AS $$
DECLARE
  k   text;
  o   jsonb;
  n   jsonb;
  uid int;
  pk  text := TG_ARGV[0];
BEGIN
  uid := NULLIF(current_setting('app.user_id', true), '')::int;
  n := to_jsonb(NEW);

  IF TG_OP = 'INSERT' THEN
    INSERT INTO findings.audit_log (entity_type, entity_id, field_changed, old_value, new_value, changed_by)
    VALUES (TG_TABLE_NAME, n ->> pk, '(created)', NULL, n ->> 'name', uid);
    RETURN NEW;
  END IF;

  o := to_jsonb(OLD);
  FOR k IN SELECT jsonb_object_keys(n) LOOP
    IF k IN ('updated_at','updated_by','last_run_at','last_success_at','last_status','last_error','last_count') THEN
      CONTINUE;
    END IF;
    IF (o -> k) IS DISTINCT FROM (n -> k) THEN
      INSERT INTO findings.audit_log (entity_type, entity_id, field_changed, old_value, new_value, changed_by)
      VALUES (TG_TABLE_NAME, n ->> pk, k, o ->> k, n ->> k, uid);
    END IF;
  END LOOP;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_asset ON context.asset;
CREATE TRIGGER trg_audit_asset AFTER INSERT OR UPDATE ON context.asset
  FOR EACH ROW EXECUTE FUNCTION findings.log_changes('asset_id');

DROP TRIGGER IF EXISTS trg_audit_technology ON context.technology;
CREATE TRIGGER trg_audit_technology AFTER INSERT OR UPDATE ON context.technology
  FOR EACH ROW EXECUTE FUNCTION findings.log_changes('technology_id');

DROP TRIGGER IF EXISTS trg_audit_feed_source ON findings.feed_source;
CREATE TRIGGER trg_audit_feed_source AFTER INSERT OR UPDATE ON findings.feed_source
  FOR EACH ROW EXECUTE FUNCTION findings.log_changes('feed_source_id');