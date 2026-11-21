-- 017_asset_cia.sql: confidencialidad, integridad y disponibilidad (C, I, D) de cada activo.
-- Se puede ejecutar varias veces. No cambia nada de lo que ya existe: las columnas aceptan vacío.
--
-- Escala 1 a 3 (1 Bajo, 2 Medio, 3 Alto). La suma C + I + D define la criticidad:
--   8 o 9 = Critical | 6 o 7 = High | 4 o 5 = Medium | 3 = Low
-- La criticidad (Critical, High, Medium, Low) sigue siendo el campo que usa el modelo de riesgo.

ALTER TABLE context.asset ADD COLUMN IF NOT EXISTS confidentiality SMALLINT CHECK (confidentiality BETWEEN 1 AND 3);
ALTER TABLE context.asset ADD COLUMN IF NOT EXISTS integrity       SMALLINT CHECK (integrity BETWEEN 1 AND 3);
ALTER TABLE context.asset ADD COLUMN IF NOT EXISTS availability    SMALLINT CHECK (availability BETWEEN 1 AND 3);

COMMENT ON COLUMN context.asset.confidentiality IS 'Confidencialidad 1 a 3; C+I+D define la criticidad (8-9 Critical, 6-7 High, 4-5 Medium, 3 Low)';
COMMENT ON COLUMN context.asset.integrity       IS 'Integridad 1 a 3';
COMMENT ON COLUMN context.asset.availability    IS 'Disponibilidad 1 a 3';

-- Para revisar: criticidad que sale de C+I+D frente a la que tiene el activo (por ejemplo, si alguien la cambió en Jira)
CREATE OR REPLACE VIEW context.v_asset_cia AS
SELECT a.asset_id,
       a.name                                         AS asset_name,
       ar.name                                        AS architecture,
       a.environment,
       a.confidentiality,
       a.integrity,
       a.availability,
       a.confidentiality + a.integrity + a.availability AS cia_total,
       CASE WHEN a.confidentiality + a.integrity + a.availability >= 8 THEN 'Critical'
            WHEN a.confidentiality + a.integrity + a.availability >= 6 THEN 'High'
            WHEN a.confidentiality + a.integrity + a.availability >= 4 THEN 'Medium'
            ELSE 'Low' END                            AS criticality_from_cia,
       a.criticality,
       (a.criticality = CASE WHEN a.confidentiality + a.integrity + a.availability >= 8 THEN 'Critical'
                             WHEN a.confidentiality + a.integrity + a.availability >= 6 THEN 'High'
                             WHEN a.confidentiality + a.integrity + a.availability >= 4 THEN 'Medium'
                             ELSE 'Low' END)          AS matches
FROM context.asset a
JOIN context.architecture ar USING (architecture_id)
WHERE a.confidentiality IS NOT NULL AND a.integrity IS NOT NULL AND a.availability IS NOT NULL;
