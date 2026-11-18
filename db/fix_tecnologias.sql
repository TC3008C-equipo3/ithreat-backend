UPDATE context.technology SET version_source = 'Supuesto'
WHERE name IN ('Envoy', 'Apache Kafka', 'Apache Spark');
UPDATE context.technology SET os_name = 'Amazon Linux', os_version = '2023' WHERE name = 'Kubernetes';
UPDATE context.technology SET os_name = NULL, os_version = NULL WHERE name = 'PostgreSQL';
