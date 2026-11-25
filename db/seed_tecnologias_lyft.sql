-- seed_tecnologias_lyft.sql: agrega las 38 tecnologías nuevas (20 con versión + 18 administradas) con sus CPE y palabras clave.
-- Se puede ejecutar varias veces. Los activos NO van aquí: se cargan con db/loadAssets.js desde data/inventory-sample.
-- Las versiones son supuestos (version_source = 'Supuesto'); las "(administrado)" no tienen versión y no se comparan contra NVD.

-- 2. Tecnologías con versión
INSERT INTO context.technology (code, name, version, vendor, category, os_name, os_version, cpe, cpe_products, keywords, version_source) VALUES
  ('TECH-011','Python','3.11.9','Python Software Foundation','Runtime',NULL,NULL,'cpe:2.3:a:python:python:3.11.9:*:*:*:*:*:*:*',ARRAY['python:python']::text[],ARRAY['python']::text[],'Supuesto'),
  ('TECH-012','Golang','1.22.3','Google','Runtime',NULL,NULL,'cpe:2.3:a:golang:go:1.22.3:*:*:*:*:*:*:*',ARRAY['golang:go']::text[],ARRAY['golang']::text[],'Supuesto'),
  ('TECH-013','Apache Flink','1.18.1','Apache','Processing',NULL,NULL,'cpe:2.3:a:apache:flink:1.18.1:*:*:*:*:*:*:*',ARRAY['apache:flink']::text[],ARRAY['apache flink','flink']::text[],'Supuesto'),
  ('TECH-014','Apache Beam','2.53.0','Apache','Processing',NULL,NULL,'cpe:2.3:a:apache:beam:2.53.0:*:*:*:*:*:*:*',ARRAY['apache:beam']::text[],ARRAY['apache beam']::text[],'Supuesto'),
  ('TECH-015','Trino','435','Trino Software Foundation','Query engine',NULL,NULL,'cpe:2.3:a:trino:trino:435:*:*:*:*:*:*:*',ARRAY['trino:trino','prestosql:presto']::text[],ARRAY['trino']::text[],'Supuesto'),
  ('TECH-016','Apache Airflow','2.8.1','Apache','Orchestration',NULL,NULL,'cpe:2.3:a:apache:airflow:2.8.1:*:*:*:*:*:*:*',ARRAY['apache:airflow']::text[],ARRAY['apache airflow','airflow']::text[],'Supuesto'),
  ('TECH-017','Apache Hive','3.1.3','Apache','Warehouse',NULL,NULL,'cpe:2.3:a:apache:hive:3.1.3:*:*:*:*:*:*:*',ARRAY['apache:hive']::text[],ARRAY['apache hive']::text[],'Supuesto'),
  ('TECH-018','ClickHouse','24.1.5','ClickHouse','Database',NULL,NULL,'cpe:2.3:a:clickhouse:clickhouse:24.1.5:*:*:*:*:*:*:*',ARRAY['clickhouse:clickhouse']::text[],ARRAY['clickhouse']::text[],'Supuesto'),
  ('TECH-019','Apache Superset','3.1.0','Apache','Dashboard',NULL,NULL,'cpe:2.3:a:apache:superset:3.1.0:*:*:*:*:*:*:*',ARRAY['apache:superset']::text[],ARRAY['apache superset','superset']::text[],'Supuesto'),
  ('TECH-020','Flyte','1.11.0','Flyte','Orchestration',NULL,NULL,'cpe:2.3:a:flyte:flyte:1.11.0:*:*:*:*:*:*:*',ARRAY['flyte:flyte','union:flyte']::text[],ARRAY['flyte','flyteadmin']::text[],'Supuesto'),
  ('TECH-021','Amundsen','4.0.0','Amundsen','Catalog',NULL,NULL,'cpe:2.3:a:amundsen:amundsen:4.0.0:*:*:*:*:*:*:*',ARRAY['amundsen:amundsen']::text[],ARRAY['amundsen']::text[],'Supuesto'),
  ('TECH-022','Keycloak','23.0.7','Red Hat','Identity',NULL,NULL,'cpe:2.3:a:redhat:keycloak:23.0.7:*:*:*:*:*:*:*',ARRAY['redhat:keycloak']::text[],ARRAY['keycloak']::text[],'Supuesto'),
  ('TECH-023','Grafana','10.2.3','Grafana Labs','Observability',NULL,NULL,'cpe:2.3:a:grafana:grafana:10.2.3:*:*:*:*:*:*:*',ARRAY['grafana:grafana']::text[],ARRAY['grafana']::text[],'Supuesto'),
  ('TECH-024','Prometheus','2.48.1','Prometheus','Observability',NULL,NULL,'cpe:2.3:a:prometheus:prometheus:2.48.1:*:*:*:*:*:*:*',ARRAY['prometheus:prometheus']::text[],ARRAY['prometheus']::text[],'Supuesto'),
  ('TECH-025','OpenSearch','2.11.1','Amazon','Observability',NULL,NULL,'cpe:2.3:a:opensearch:opensearch:2.11.1:*:*:*:*:*:*:*',ARRAY['opensearch:opensearch']::text[],ARRAY['opensearch']::text[],'Supuesto'),
  ('TECH-026','Jenkins','2.440.1','Jenkins','CI/CD',NULL,NULL,'cpe:2.3:a:jenkins:jenkins:2.440.1:*:*:*:*:*:*:*',ARRAY['jenkins:jenkins']::text[],ARRAY['jenkins']::text[],'Supuesto'),
  ('TECH-027','containerd','1.7.11','Linux Foundation','Container runtime',NULL,NULL,'cpe:2.3:a:linuxfoundation:containerd:1.7.11:*:*:*:*:*:*:*',ARRAY['linuxfoundation:containerd','containerd:containerd']::text[],ARRAY['containerd']::text[],'Supuesto'),
  ('TECH-028','Cisco ASA','9.18.4','Cisco','Firewall',NULL,NULL,'cpe:2.3:a:cisco:adaptive_security_appliance_software:9.18.4:*:*:*:*:*:*:*',ARRAY['cisco:adaptive_security_appliance_software']::text[],ARRAY['cisco asa']::text[],'Supuesto'),
  ('TECH-029','Windows Server','2022','Microsoft','OS','Windows Server','2022','cpe:2.3:a:microsoft:windows_server_2022:2022:*:*:*:*:*:*:*',ARRAY['microsoft:windows_server_2022']::text[],ARRAY['windows server']::text[],'Supuesto'),
  ('TECH-030','Microsoft SQL Server','2019','Microsoft','Database','Windows Server','2022','cpe:2.3:a:microsoft:sql_server:2019:*:*:*:*:*:*:*',ARRAY['microsoft:sql_server']::text[],ARRAY['sql server']::text[],'Supuesto')
ON CONFLICT (code) DO NOTHING;

-- 3. Tecnologías administradas (sin versión)
INSERT INTO context.technology (code, name, version, vendor, category, version_source) VALUES
  ('TECH-M01','Amazon CloudFront (administrado)','N/A','AWS','Red','Supuesto'),
  ('TECH-M02','AWS WAF (administrado)','N/A','AWS','Seguridad','Supuesto'),
  ('TECH-M03','Amazon API Gateway (administrado)','N/A','AWS','Red','Supuesto'),
  ('TECH-M04','Amazon SQS (administrado)','N/A','AWS','Mensajería','Supuesto'),
  ('TECH-M05','Amazon SNS (administrado)','N/A','AWS','Mensajería','Supuesto'),
  ('TECH-M06','AWS Secrets Manager (administrado)','N/A','AWS','Seguridad','Supuesto'),
  ('TECH-M07','AWS KMS (administrado)','N/A','AWS','Seguridad','Supuesto'),
  ('TECH-M08','AWS IAM (administrado)','N/A','AWS','Seguridad','Supuesto'),
  ('TECH-M09','Amazon ECR (administrado)','N/A','AWS','Contenedores','Supuesto'),
  ('TECH-M10','Amazon Kinesis (administrado)','N/A','AWS','Mensajería','Supuesto'),
  ('TECH-M11','SAP S/4HANA (administrado)','N/A','SAP','ERP','Supuesto'),
  ('TECH-M12','Salesforce (administrado)','N/A','Salesforce','CRM','Supuesto'),
  ('TECH-M13','Workday (administrado)','N/A','Workday','RR.HH.','Supuesto'),
  ('TECH-M14','Microsoft 365 (administrado)','N/A','Microsoft','Colaboración','Supuesto'),
  ('TECH-M15','Zendesk (administrado)','N/A','Zendesk','Soporte','Supuesto'),
  ('TECH-M16','DocuSign CLM (administrado)','N/A','DocuSign','Legal','Supuesto'),
  ('TECH-M17','HubSpot (administrado)','N/A','HubSpot','Marketing','Supuesto'),
  ('TECH-M18','Okta (administrado)','N/A','Okta','Identidad','Supuesto')
ON CONFLICT (code) DO NOTHING;

