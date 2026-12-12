CREATE TABLE IF NOT EXISTS floria_notify_receipts (
    gateway text NOT NULL,
    request_key text NOT NULL,
    key_hash text NOT NULL,
    fingerprint text NOT NULL,
    response text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (gateway, request_key)
);
CREATE INDEX IF NOT EXISTS floria_receipt_time ON floria_notify_receipts (gateway, created_at);
CREATE INDEX IF NOT EXISTS floria_receipt_lookup ON floria_notify_receipts (gateway, key_hash);
CREATE TABLE IF NOT EXISTS floria_notify_jobs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    gateway text NOT NULL,
    request_key text NOT NULL,
    device_id text NOT NULL,
    payload text NOT NULL,
    due timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease bigint NOT NULL DEFAULT 0,
    terminal text CHECK (terminal IN ('dead', 'corrupt')),
    UNIQUE (gateway, request_key, device_id),
    FOREIGN KEY (gateway, request_key) REFERENCES floria_notify_receipts ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS floria_job_due ON floria_notify_jobs (gateway, due, id) WHERE terminal IS NULL;
CREATE INDEX IF NOT EXISTS floria_job_dead ON floria_notify_jobs (gateway, due DESC, id DESC) WHERE terminal = 'dead';
