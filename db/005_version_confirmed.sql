-- 005_version_confirmed.sql: cuarto nivel de verificacion (se puede ejecutar varias veces)
--   Version confirmed = Nessus vio que el activo corre la version a la que apunta el CVE del feed,
--                       aunque no tenga un chequeo propio para ese CVE
ALTER TABLE findings.finding DROP CONSTRAINT IF EXISTS chk_finding_verification;
ALTER TABLE findings.finding ADD CONSTRAINT chk_finding_verification
  CHECK (verification IN ('Confirmed', 'Version confirmed', 'Not detected', 'Not verifiable'));