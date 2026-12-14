-- MedSecure M0: PostgreSQL-backed job queue (ADR-010, ADR-021; LLD section 3).

CREATE TYPE job_state AS ENUM ('QUEUED', 'RUNNING', 'SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED');

CREATE TABLE processing_job (
    id                  uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id     uuid NOT NULL REFERENCES organization (id) ON DELETE RESTRICT,
    job_type            text NOT NULL,
    contract_version    integer NOT NULL,
    state               job_state NOT NULL DEFAULT 'QUEUED',
    priority            smallint NOT NULL DEFAULT 100,
    payload             jsonb NOT NULL DEFAULT '{}'::jsonb,
    artifact_id         uuid,
    idempotency_key     text NOT NULL,
    attempts            integer NOT NULL DEFAULT 0,
    max_attempts        integer NOT NULL DEFAULT 3,
    lease_seconds       integer NOT NULL DEFAULT 300,
    timeout_seconds     integer NOT NULL DEFAULT 120,
    available_at        timestamptz NOT NULL DEFAULT now(),
    lease_owner         text,
    lease_token         uuid,
    lease_expires_at    timestamptz,
    last_error_code     text,
    last_error          text,
    result_digest       char(64),
    result_summary      jsonb,
    warnings            jsonb NOT NULL DEFAULT '[]'::jsonb,
    supersedes_job_id   uuid,
    created_at          timestamptz NOT NULL DEFAULT now(),
    created_by_type     actor_type NOT NULL,
    created_by_user_id  uuid,
    started_at          timestamptz,
    finished_at         timestamptz,
    CONSTRAINT processing_job_org_id_uk UNIQUE (organization_id, id),
    CONSTRAINT processing_job_idempotency_uk UNIQUE (organization_id, job_type, idempotency_key),
    CONSTRAINT processing_job_artifact_fk FOREIGN KEY (organization_id, artifact_id)
        REFERENCES artifact (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT processing_job_supersedes_fk FOREIGN KEY (organization_id, supersedes_job_id)
        REFERENCES processing_job (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT processing_job_created_by_fk FOREIGN KEY (organization_id, created_by_user_id)
        REFERENCES app_user (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT processing_job_type_ck CHECK (job_type ~ '^[A-Z][A-Z0-9_]{1,63}$'),
    CONSTRAINT processing_job_contract_ck CHECK (contract_version >= 1),
    CONSTRAINT processing_job_attempts_ck CHECK (attempts >= 0 AND attempts <= max_attempts),
    CONSTRAINT processing_job_max_attempts_ck CHECK (max_attempts BETWEEN 1 AND 10),
    CONSTRAINT processing_job_lease_seconds_ck CHECK (lease_seconds BETWEEN 10 AND 3600),
    CONSTRAINT processing_job_timeout_ck CHECK (timeout_seconds BETWEEN 1 AND 3600),
    CONSTRAINT processing_job_running_lease_ck CHECK (
        state <> 'RUNNING'
        OR (lease_owner IS NOT NULL AND lease_token IS NOT NULL AND lease_expires_at IS NOT NULL)),
    CONSTRAINT processing_job_queued_no_lease_ck CHECK (
        state <> 'QUEUED' OR (lease_owner IS NULL AND lease_token IS NULL AND lease_expires_at IS NULL)),
    CONSTRAINT processing_job_finished_ck CHECK (
        (state IN ('SUCCEEDED', 'PARTIAL', 'FAILED', 'CANCELLED')) = (finished_at IS NOT NULL)),
    CONSTRAINT processing_job_digest_ck CHECK (
        state NOT IN ('SUCCEEDED', 'PARTIAL') OR result_digest IS NOT NULL),
    CONSTRAINT processing_job_digest_format_ck CHECK (result_digest IS NULL OR result_digest ~ '^[0-9a-f]{64}$'),
    CONSTRAINT processing_job_created_by_ck CHECK (created_by_type <> 'USER' OR created_by_user_id IS NOT NULL)
);

CREATE INDEX processing_job_claim_idx ON processing_job (priority, created_at) WHERE state = 'QUEUED';
CREATE INDEX processing_job_lease_idx ON processing_job (lease_expires_at) WHERE state = 'RUNNING';
CREATE INDEX processing_job_artifact_idx ON processing_job (artifact_id);

CREATE TABLE processing_job_record_error (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id  uuid NOT NULL,
    job_id           uuid NOT NULL,
    record_ref       text NOT NULL,
    code             text NOT NULL,
    message          text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT processing_job_record_error_job_fk FOREIGN KEY (organization_id, job_id)
        REFERENCES processing_job (organization_id, id) ON DELETE RESTRICT
);
CREATE INDEX processing_job_record_error_job_idx ON processing_job_record_error (job_id);

CREATE TRIGGER processing_job_record_error_insert_only
    BEFORE UPDATE OR DELETE ON processing_job_record_error
    FOR EACH ROW EXECUTE FUNCTION reject_update_delete();

-- ---------------------------------------------------------------------------
-- Guard: the worker role may only claim a queued job or extend its own lease.
-- Column grants restrict which columns it can touch; this restricts how.
-- ---------------------------------------------------------------------------
CREATE FUNCTION processing_job_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    is_worker boolean := pg_has_role(current_user, 'medsecure_worker_role', 'MEMBER')
                         AND NOT pg_has_role(current_user, 'medsecure_app_role', 'MEMBER');
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'medsecure: jobs are never deleted' USING ERRCODE = 'P0001', HINT = 'no_delete';
    END IF;

    IF NOT is_worker THEN
        RETURN NEW;
    END IF;

    -- Claim: QUEUED -> RUNNING with a fresh lease.
    IF OLD.state = 'QUEUED' AND NEW.state = 'RUNNING'
       AND NEW.attempts = OLD.attempts + 1
       AND NEW.lease_token IS NOT NULL
       AND NEW.lease_owner IS NOT NULL
       AND NEW.lease_expires_at > now() THEN
        RETURN NEW;
    END IF;

    -- Heartbeat: same lease, later expiry, nothing else changes.
    IF OLD.state = 'RUNNING' AND NEW.state = 'RUNNING'
       AND NEW.lease_token = OLD.lease_token
       AND NEW.lease_owner = OLD.lease_owner
       AND NEW.attempts = OLD.attempts
       AND NEW.started_at IS NOT DISTINCT FROM OLD.started_at
       AND NEW.lease_expires_at >= OLD.lease_expires_at THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION 'medsecure: the worker may only claim a queued job or extend its own lease'
        USING ERRCODE = '42501';
END
$$;

CREATE TRIGGER processing_job_guard
    BEFORE UPDATE OR DELETE ON processing_job
    FOR EACH ROW EXECUTE FUNCTION processing_job_guard();

-- ---------------------------------------------------------------------------
-- Queue functions. SECURITY INVOKER: they run with the caller's privileges,
-- so grants and the guard above still apply.
-- ---------------------------------------------------------------------------

-- Worker: claim the next available job for the given job types.
CREATE FUNCTION claim_job(p_worker text, p_job_types text[], p_lease_token uuid)
RETURNS TABLE (
    id uuid, organization_id uuid, job_type text, contract_version integer, payload jsonb,
    artifact_id uuid, attempts integer, max_attempts integer, lease_seconds integer,
    timeout_seconds integer, lease_token uuid, lease_expires_at timestamptz
)
LANGUAGE sql AS $$
    UPDATE processing_job j
       SET state = 'RUNNING',
           lease_owner = p_worker,
           lease_token = p_lease_token,
           lease_expires_at = now() + make_interval(secs => j.lease_seconds),
           attempts = j.attempts + 1,
           started_at = COALESCE(j.started_at, now())
     WHERE j.id = (
               SELECT q.id
                 FROM processing_job q
                WHERE q.state = 'QUEUED'
                  AND q.available_at <= now()
                  AND q.job_type = ANY (p_job_types)
                ORDER BY q.priority, q.created_at
                LIMIT 1
                  FOR UPDATE SKIP LOCKED)
    RETURNING j.id, j.organization_id, j.job_type, j.contract_version, j.payload, j.artifact_id,
              j.attempts, j.max_attempts, j.lease_seconds, j.timeout_seconds, j.lease_token, j.lease_expires_at;
$$;

-- Worker: extend its own lease. Returns false when the lease is lost.
CREATE FUNCTION extend_lease(p_job_id uuid, p_lease_token uuid)
RETURNS boolean
LANGUAGE plpgsql AS $$
DECLARE
    updated integer;
BEGIN
    UPDATE processing_job
       SET lease_expires_at = now() + make_interval(secs => lease_seconds)
     WHERE id = p_job_id
       AND state = 'RUNNING'
       AND lease_token = p_lease_token
       AND lease_expires_at > now();
    GET DIAGNOSTICS updated = ROW_COUNT;
    RETURN updated = 1;
END
$$;

-- Backoff: about 30 s, 2 min, 8 min (x4 per attempt), capped at 30 min, with +/-20 % jitter.
CREATE FUNCTION job_backoff(p_attempts integer)
RETURNS interval
LANGUAGE sql VOLATILE AS $$
    SELECT make_interval(secs => LEAST(30 * power(4, GREATEST(p_attempts, 1) - 1), 1800) * (0.8 + random() * 0.4));
$$;

-- Java: return a RUNNING job to the queue, or fail it when attempts are exhausted.
CREATE FUNCTION requeue_or_fail_job(p_job_id uuid, p_error_code text, p_error text)
RETURNS job_state
LANGUAGE plpgsql AS $$
DECLARE
    new_state job_state;
BEGIN
    UPDATE processing_job
       SET state = CASE WHEN attempts < max_attempts THEN 'QUEUED'::job_state ELSE 'FAILED'::job_state END,
           available_at = CASE WHEN attempts < max_attempts THEN now() + job_backoff(attempts) ELSE available_at END,
           finished_at = CASE WHEN attempts < max_attempts THEN NULL ELSE now() END,
           last_error_code = CASE WHEN attempts < max_attempts THEN p_error_code ELSE 'ATTEMPTS_EXHAUSTED' END,
           last_error = p_error,
           lease_owner = NULL,
           lease_token = NULL,
           lease_expires_at = NULL
     WHERE id = p_job_id AND state = 'RUNNING'
    RETURNING state INTO new_state;
    RETURN new_state;
END
$$;

-- Java sweeper: recover jobs whose lease expired (worker crash or hang).
CREATE FUNCTION sweep_expired_jobs()
RETURNS TABLE (job_id uuid, organization_id uuid, new_state job_state)
LANGUAGE plpgsql AS $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT j.id, j.organization_id
          FROM processing_job j
         WHERE j.state = 'RUNNING' AND j.lease_expires_at < now()
         ORDER BY j.lease_expires_at
           FOR UPDATE SKIP LOCKED
    LOOP
        job_id := r.id;
        organization_id := r.organization_id;
        new_state := requeue_or_fail_job(r.id, 'LEASE_EXPIRED', 'Lease expired before a result was accepted');
        RETURN NEXT;
    END LOOP;
END
$$;

REVOKE EXECUTE ON FUNCTION claim_job(text, text[], uuid), extend_lease(uuid, uuid),
    job_backoff(integer), requeue_or_fail_job(uuid, text, text), sweep_expired_jobs() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION claim_job(text, text[], uuid), extend_lease(uuid, uuid) TO medsecure_worker_role;
GRANT EXECUTE ON FUNCTION job_backoff(integer), requeue_or_fail_job(uuid, text, text), sweep_expired_jobs()
    TO medsecure_app_role;

-- ---------------------------------------------------------------------------
-- Privileges
-- ---------------------------------------------------------------------------
GRANT SELECT, INSERT, UPDATE ON processing_job TO medsecure_app_role;
GRANT SELECT, INSERT ON processing_job_record_error TO medsecure_app_role;

GRANT SELECT ON processing_job TO medsecure_worker_role;
GRANT UPDATE (state, lease_owner, lease_token, lease_expires_at, attempts, started_at)
    ON processing_job TO medsecure_worker_role;
