CREATE TABLE IF NOT EXISTS decision_log (
    seq        BIGINT      PRIMARY KEY,
    prev_hash  TEXT        NOT NULL,
    hash       TEXT        NOT NULL UNIQUE,
    body       TEXT        NOT NULL,
    stored_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION decision_log_reject_change() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'decision_log is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS decision_log_no_update ON decision_log;
CREATE TRIGGER decision_log_no_update
    BEFORE UPDATE OR DELETE ON decision_log
    FOR EACH ROW EXECUTE FUNCTION decision_log_reject_change();

DROP TRIGGER IF EXISTS decision_log_no_truncate ON decision_log;
CREATE TRIGGER decision_log_no_truncate
    BEFORE TRUNCATE ON decision_log
    FOR EACH STATEMENT EXECUTE FUNCTION decision_log_reject_change();
