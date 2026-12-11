-- MedSecure M0: platform foundation
-- Implements ADR-011, ADR-012, ADR-017, ADR-022 (M0 part).
-- Requires PostgreSQL 18 (uuidv7()). Runs as the schema owner role.

-- ---------------------------------------------------------------------------
-- Group roles. Deployment scripts create them (with login users as members)
-- before migrations run; this block only covers environments that did not.
-- ---------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'medsecure_app_role') THEN
        CREATE ROLE medsecure_app_role NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'medsecure_worker_role') THEN
        CREATE ROLE medsecure_worker_role NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'medsecure_purge_role') THEN
        -- Reserved for the future purge procedure (ADR-022). Unused by the application.
        CREATE ROLE medsecure_purge_role NOLOGIN;
    END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------------
CREATE TYPE classification AS ENUM ('PUBLIC', 'INTERNAL', 'RESTRICTED');
CREATE TYPE actor_type     AS ENUM ('USER', 'SYSTEM', 'AI');
CREATE TYPE app_role       AS ENUM ('ANALYST', 'REVIEWER', 'ADMIN');
CREATE TYPE artifact_type  AS ENUM ('SBOM', 'SCANNER_EXPORT', 'INTEL_REPORT', 'STIX_BUNDLE', 'ATTACHMENT', 'REPORT_EXPORT');
CREATE TYPE lineage_status AS ENUM ('ORIGINAL', 'DERIVED', 'UNKNOWN');

-- ---------------------------------------------------------------------------
-- Shared trigger functions
-- ---------------------------------------------------------------------------

-- Insert-only tables (ADR-019). The future purge procedure will be the only exception.
CREATE FUNCTION reject_update_delete() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'medsecure: % is insert-only (% rejected)', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'P0001', HINT = 'insert_only';
END
$$;

-- ---------------------------------------------------------------------------
-- Organizations and users
-- ---------------------------------------------------------------------------
CREATE TABLE organization (
    id                    uuid PRIMARY KEY DEFAULT uuidv7(),
    name                  text NOT NULL,
    separation_of_duties  boolean NOT NULL DEFAULT true,
    active                boolean NOT NULL DEFAULT true,
    created_at            timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT organization_name_uk UNIQUE (name)
);

CREATE TABLE app_user (
    id                  uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id     uuid NOT NULL REFERENCES organization (id) ON DELETE RESTRICT,
    -- Usernames are unique across organizations so the login form needs no organization field.
    username            text NOT NULL,
    password_hash       text NOT NULL,
    clearance           classification NOT NULL DEFAULT 'INTERNAL',
    active              boolean NOT NULL DEFAULT true,
    external_subject    text,                       -- reserved for OIDC (ADR-011)
    last_login_at       timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    created_by_type     actor_type NOT NULL DEFAULT 'SYSTEM',
    created_by_user_id  uuid REFERENCES app_user (id) ON DELETE RESTRICT,
    CONSTRAINT app_user_username_uk UNIQUE (username),
    CONSTRAINT app_user_org_id_uk UNIQUE (organization_id, id),
    CONSTRAINT app_user_username_format_ck CHECK (username = lower(username) AND length(username) BETWEEN 3 AND 64),
    CONSTRAINT app_user_created_by_ck CHECK (created_by_type <> 'USER' OR created_by_user_id IS NOT NULL)
);

-- Role grants are never deleted; revocation is recorded (ADR-022).
CREATE TABLE user_role (
    id                  uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id     uuid NOT NULL,
    user_id             uuid NOT NULL,
    role                app_role NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    created_by_type     actor_type NOT NULL DEFAULT 'SYSTEM',
    created_by_user_id  uuid,
    revoked_at          timestamptz,
    revoked_by_user_id  uuid,
    CONSTRAINT user_role_user_fk FOREIGN KEY (organization_id, user_id)
        REFERENCES app_user (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT user_role_created_by_fk FOREIGN KEY (organization_id, created_by_user_id)
        REFERENCES app_user (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT user_role_revoked_by_fk FOREIGN KEY (organization_id, revoked_by_user_id)
        REFERENCES app_user (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT user_role_revoke_ck CHECK ((revoked_at IS NULL) = (revoked_by_user_id IS NULL))
);
CREATE UNIQUE INDEX user_role_active_uk ON user_role (user_id, role) WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- Audit (ADR-012). Deliberately no foreign key on (entity_type, entity_id):
-- audit covers every table and must survive a future purge.
-- ---------------------------------------------------------------------------
CREATE TABLE audit_event (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id  uuid REFERENCES organization (id) ON DELETE RESTRICT,  -- NULL only for pre-authentication events
    actor_type       actor_type NOT NULL,
    actor_user_id    uuid REFERENCES app_user (id) ON DELETE RESTRICT,
    action           text NOT NULL,
    entity_type      text,
    entity_id        uuid,
    changed_fields   jsonb NOT NULL DEFAULT '{}'::jsonb,   -- {"field": {"old": ..., "new": ...}}
    reason           text,
    correlation_id   text,
    occurred_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT audit_event_actor_ck CHECK (actor_type <> 'USER' OR actor_user_id IS NOT NULL),
    CONSTRAINT audit_event_changed_fields_ck CHECK (jsonb_typeof(changed_fields) = 'object')
);
CREATE INDEX audit_event_org_time_idx ON audit_event (organization_id, occurred_at DESC);
CREATE INDEX audit_event_entity_idx ON audit_event (entity_type, entity_id);

CREATE TRIGGER audit_event_insert_only
    BEFORE UPDATE OR DELETE ON audit_event
    FOR EACH ROW EXECUTE FUNCTION reject_update_delete();

-- ---------------------------------------------------------------------------
-- Artifacts (ADR-017). One table for every artifact type.
-- intelligence source and purge request columns are added with their tables (M3A, post-MVP).
-- ---------------------------------------------------------------------------
CREATE TABLE artifact (
    id                   uuid PRIMARY KEY DEFAULT uuidv7(),
    organization_id      uuid NOT NULL REFERENCES organization (id) ON DELETE RESTRICT,
    artifact_type        artifact_type NOT NULL,
    sha256               char(64) NOT NULL,
    storage_key          text NOT NULL,
    original_file_name   text NOT NULL,
    media_type           text NOT NULL,
    size_bytes           bigint NOT NULL,
    classification       classification NOT NULL,
    lineage_status       lineage_status NOT NULL DEFAULT 'UNKNOWN',
    source_published_at  timestamptz,
    collected_at         timestamptz NOT NULL,
    collection_method    text NOT NULL,
    ingested_at          timestamptz NOT NULL DEFAULT now(),
    idempotency_key      text NOT NULL,
    retention_until      timestamptz,
    purged_at            timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    created_by_type      actor_type NOT NULL,
    created_by_user_id   uuid,
    CONSTRAINT artifact_org_id_uk UNIQUE (organization_id, id),
    CONSTRAINT artifact_idempotency_uk UNIQUE (organization_id, idempotency_key),
    CONSTRAINT artifact_created_by_fk FOREIGN KEY (organization_id, created_by_user_id)
        REFERENCES app_user (organization_id, id) ON DELETE RESTRICT,
    CONSTRAINT artifact_sha256_ck CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT artifact_size_ck CHECK (size_bytes >= 0),
    CONSTRAINT artifact_idempotency_key_ck CHECK (length(idempotency_key) BETWEEN 8 AND 200),
    CONSTRAINT artifact_created_by_ck CHECK (created_by_type <> 'USER' OR created_by_user_id IS NOT NULL)
);
CREATE INDEX artifact_sha256_idx ON artifact (sha256);
CREATE INDEX artifact_org_ingested_idx ON artifact (organization_id, ingested_at DESC);

-- Artifact rows are immutable except for analyst lineage decisions and retention.
-- purged_at is reserved for the purge role (ADR-022).
CREATE FUNCTION artifact_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'medsecure: artifacts are never deleted in ordinary operation'
            USING ERRCODE = 'P0001', HINT = 'no_delete';
    END IF;

    IF (NEW.organization_id, NEW.artifact_type, NEW.sha256, NEW.storage_key, NEW.original_file_name,
        NEW.media_type, NEW.size_bytes, NEW.classification, NEW.source_published_at, NEW.collected_at,
        NEW.collection_method, NEW.ingested_at, NEW.idempotency_key, NEW.created_at, NEW.created_by_type,
        NEW.created_by_user_id)
       IS DISTINCT FROM
       (OLD.organization_id, OLD.artifact_type, OLD.sha256, OLD.storage_key, OLD.original_file_name,
        OLD.media_type, OLD.size_bytes, OLD.classification, OLD.source_published_at, OLD.collected_at,
        OLD.collection_method, OLD.ingested_at, OLD.idempotency_key, OLD.created_at, OLD.created_by_type,
        OLD.created_by_user_id) THEN
        RAISE EXCEPTION 'medsecure: artifact provenance columns are immutable'
            USING ERRCODE = 'P0001', HINT = 'immutable';
    END IF;

    IF NEW.purged_at IS DISTINCT FROM OLD.purged_at
       AND NOT pg_has_role(current_user, 'medsecure_purge_role', 'MEMBER') THEN
        RAISE EXCEPTION 'medsecure: only the purge role may set purged_at'
            USING ERRCODE = '42501';
    END IF;

    RETURN NEW;
END
$$;

CREATE TRIGGER artifact_guard
    BEFORE UPDATE OR DELETE ON artifact
    FOR EACH ROW EXECUTE FUNCTION artifact_guard();

-- ---------------------------------------------------------------------------
-- Privileges. No DELETE anywhere (ADR-022). Insert-only tables get no UPDATE.
-- ---------------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO medsecure_app_role, medsecure_worker_role;

GRANT SELECT, INSERT, UPDATE ON organization, app_user, user_role, artifact TO medsecure_app_role;
GRANT SELECT, INSERT ON audit_event TO medsecure_app_role;

-- The worker reads artifact metadata to locate files; it never writes them.
GRANT SELECT ON artifact TO medsecure_worker_role;
