-- 004_verification.sql: que dijo Nessus de cada hallazgo (se puede ejecutar varias veces)
--   Confirmed       = Nessus lo detecto
--   Not detected    = Nessus tenia forma de verlo (escaneo con credenciales del sistema operativo) y no lo vio
--   Not verifiable  = Nessus no puede verlo (contenedor, servicio administrado, equipo sin escanear)
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS verification      TEXT NOT NULL DEFAULT 'Not verifiable';
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS verification_at   TIMESTAMPTZ;
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS verification_note TEXT;

ALTER TABLE findings.finding DROP CONSTRAINT IF EXISTS chk_finding_verification;
ALTER TABLE findings.finding ADD CONSTRAINT chk_finding_verification
  CHECK (verification IN ('Confirmed', 'Version confirmed', 'Not detected', 'Not verifiable'));
-- (incluye 'Version confirmed', que formalizó 005: así este archivo se puede repetir aunque ya existan datos)

-- Que tanto puede ver Nessus de cada activo:
--   os   = escaneo con credenciales (SSH): revisa los paquetes del sistema operativo
--   none = solo ve puertos y servicios desde la red (contenedores, servicios administrados)
ALTER TABLE findings.scan_target ADD COLUMN IF NOT EXISTS coverage TEXT NOT NULL DEFAULT 'none';
ALTER TABLE findings.scan_target DROP CONSTRAINT IF EXISTS chk_scan_target_coverage;
ALTER TABLE findings.scan_target ADD CONSTRAINT chk_scan_target_coverage CHECK (coverage IN ('os', 'none'));

-- Lo que ya estaba confirmado por Nessus antes de esta migracion
UPDATE findings.finding SET verification = 'Confirmed', verification_at = COALESCE(nessus_seen_at, now())
WHERE detected_by IN ('Nessus', 'Ambos') AND verification = 'Not verifiable';