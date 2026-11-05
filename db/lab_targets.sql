-- Mapeo del laboratorio: la VM 192.168.56.103 hace de varios activos de Lyft
INSERT INTO findings.scan_target (ip, port, asset_id, ignore, note)
SELECT '192.168.56.103'::inet, v.port, a.asset_id, v.ignore, v.note
FROM (VALUES
  (NULL::int, 'Hosts Ubuntu',      false, 'Resto de hallazgos de la VM = sistema operativo'),
  (6379,      'ElastiCache Redis', false, 'Contenedor redis:7.2.0'),
  (8080,      'ALB Nginx',         false, 'Contenedor nginx:1.24.0'),
  (5432,      'RDS PostgreSQL',    false, 'Contenedor postgres:15.10'),
  (3000,      'Matching Service',  false, 'Contenedor node:20.11.0')
) AS v(port, asset, ignore, note)
JOIN context.asset a ON a.name = v.asset
ON CONFLICT DO NOTHING;

-- El puerto 8834 es el propio Nessus de la VM: no es parte de Lyft
INSERT INTO findings.scan_target (ip, port, asset_id, ignore, note)
VALUES ('192.168.56.103', 8834, NULL, true, 'Nessus del laboratorio, no es un activo')
ON CONFLICT DO NOTHING;