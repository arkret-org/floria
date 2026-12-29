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
CREATE TABLE IF NOT EXISTS floria_notify_usage (
    gateway text PRIMARY KEY,
    pending_jobs bigint NOT NULL DEFAULT 0 CHECK (pending_jobs >= 0),
    pending_bytes bigint NOT NULL DEFAULT 0 CHECK (pending_bytes >= 0)
);
CREATE TABLE IF NOT EXISTS floria_notify_jobs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    gateway text NOT NULL,
    request_key text NOT NULL,
    push_registration_handle text NOT NULL,
    payload text NOT NULL,
    reserved_bytes bigint NOT NULL CHECK (reserved_bytes > 0),
    due timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease bigint NOT NULL DEFAULT 0,
    terminal text CHECK (terminal IN ('dead', 'corrupt')),
    CHECK (terminal IS NOT NULL OR octet_length(payload) <= reserved_bytes),
    UNIQUE (gateway, request_key, push_registration_handle),
    FOREIGN KEY (gateway, request_key) REFERENCES floria_notify_receipts ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS floria_job_due ON floria_notify_jobs (gateway, due, id) WHERE terminal IS NULL;
CREATE INDEX IF NOT EXISTS floria_job_dead ON floria_notify_jobs (gateway, due DESC, id DESC) WHERE terminal = 'dead';

CREATE INDEX IF NOT EXISTS floria_job_corrupt ON floria_notify_jobs (gateway, due, id) WHERE terminal = 'corrupt';

-- One reservation covers a live job through every claim and retry. Release
-- only on the first transition out of the live set, including quarantine.
CREATE OR REPLACE FUNCTION floria_release_notify_job() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' OR NEW.terminal IS NOT NULL THEN
        UPDATE floria_notify_usage SET pending_jobs = pending_jobs - 1,
            pending_bytes = pending_bytes - OLD.reserved_bytes
        WHERE gateway = OLD.gateway;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'notify budget missing';
        END IF;
    END IF;
    RETURN NULL;
END;
$$;
CREATE OR REPLACE TRIGGER floria_release_notify_job
    AFTER DELETE OR UPDATE OF terminal ON floria_notify_jobs
    FOR EACH ROW WHEN (OLD.terminal IS NULL) EXECUTE FUNCTION floria_release_notify_job();

-- Only a route digest is stored. The signing source partitions provider failures.
CREATE TABLE IF NOT EXISTS floria_provider_budget (
    gateway text NOT NULL,
    route bytea NOT NULL,
    failures integer NOT NULL DEFAULT 0 CHECK (failures BETWEEN 0 AND 5),
    blocked_until timestamptz NOT NULL DEFAULT '-infinity',
    touched timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (gateway, route)
);
CREATE INDEX IF NOT EXISTS floria_provider_idle ON floria_provider_budget (gateway, touched);
CREATE TABLE IF NOT EXISTS floria_provider_permits (
    gateway text NOT NULL,
    route bytea NOT NULL,
    job bigint NOT NULL,
    lease bigint NOT NULL,
    expires timestamptz NOT NULL,
    PRIMARY KEY (gateway, route, job),
    FOREIGN KEY (gateway, route) REFERENCES floria_provider_budget ON DELETE CASCADE
);
