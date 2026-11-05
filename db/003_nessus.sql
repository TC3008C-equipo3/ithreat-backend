-- 003_nessus.sql: importacion de reportes de Nessus (se puede ejecutar varias veces)

-- 1. Que activo corresponde a cada IP/puerto escaneado
--    port NULL = "todo lo que no tenga fila propia en esa IP" (normalmente el sistema operativo / host)
--    ignore = true => los hallazgos de ese IP/puerto se descartan (ej. el propio Nessus en el 8834)
CREATE TABLE IF NOT EXISTS findings.scan_target (
  scan_target_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  ip         INET NOT NULL,
  port       INT CHECK (port BETWEEN 1 AND 65535),
  asset_id   INT REFERENCES context.asset ON DELETE CASCADE,
  ignore     BOOLEAN NOT NULL DEFAULT false,
  note       TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (ignore OR asset_id IS NOT NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_scan_target ON findings.scan_target (ip, COALESCE(port, 0));

-- 2. Historial de reportes importados
CREATE TABLE IF NOT EXISTS findings.nessus_scan (
  nessus_scan_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  file_name      TEXT NOT NULL UNIQUE,
  scan_start     TIMESTAMPTZ,
  scan_end       TIMESTAMPTZ,
  hosts          INT NOT NULL DEFAULT 0,
  results        INT NOT NULL DEFAULT 0,
  imported_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. Lo que Nessus aporta a cada hallazgo
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS nessus_plugin_id INT;
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS nessus_risk      TEXT;
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS nessus_seen_at   TIMESTAMPTZ;
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS nessus_scan_id   INT REFERENCES findings.nessus_scan ON DELETE SET NULL;
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS evidence         TEXT;
ALTER TABLE findings.finding ADD COLUMN IF NOT EXISTS solution         TEXT;