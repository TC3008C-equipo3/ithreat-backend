
-- 015_communication_state.sql
-- Separa los controles de cada comunicación (diario, semanal, inmediato)

DO $$
DECLARE
  t record;
  found boolean := false;
BEGIN
  FOR t IN
    SELECT table_schema, table_name
    FROM information_schema.tables
    WHERE table_name = 'communication_state'
  LOOP
    found := true;

    EXECUTE format(
      'ALTER TABLE %I.%I ADD COLUMN IF NOT EXISTS last_daily_reported_at TIMESTAMPTZ',
      t.table_schema, t.table_name
    );

    EXECUTE format(
      'ALTER TABLE %I.%I ADD COLUMN IF NOT EXISTS last_weekly_newsflash_at TIMESTAMPTZ',
      t.table_schema, t.table_name
    );

    EXECUTE format(
      'ALTER TABLE %I.%I ADD COLUMN IF NOT EXISTS last_immediate_at TIMESTAMPTZ',
      t.table_schema, t.table_name
    );

    EXECUTE format(
      'ALTER TABLE %I.%I ADD COLUMN IF NOT EXISTS last_immediate_risk TEXT',
      t.table_schema, t.table_name
    );

    EXECUTE format(
      'ALTER TABLE %I.%I DROP CONSTRAINT IF EXISTS chk_comm_state_immediate_risk',
      t.table_schema, t.table_name
    );

    EXECUTE format(
      'ALTER TABLE %I.%I ADD CONSTRAINT chk_comm_state_immediate_risk CHECK (last_immediate_risk IN (''P1'',''P2'',''P3'',''P4''))',
      t.table_schema, t.table_name
    );

    IF EXISTS (
      SELECT 1
      FROM information_schema.columns
      WHERE table_schema = t.table_schema
        AND table_name = t.table_name
        AND column_name = 'last_reported_at'
    ) THEN
      EXECUTE format(
        'UPDATE %I.%I
         SET last_daily_reported_at = last_reported_at
         WHERE last_daily_reported_at IS NULL
         AND last_reported_at IS NOT NULL',
        t.table_schema, t.table_name
      );
    END IF;
  END LOOP;

  IF NOT found THEN
    RAISE NOTICE
      'No existe la tabla communication_state en esta base: no se cambió nada.';
  END IF;
END $$;
