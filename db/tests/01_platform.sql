-- Platform rules: insert-only audit, no deletes, artifact immutability, tenant-consistent keys.
BEGIN;
SELECT test_support.seed();

INSERT INTO audit_event (organization_id, actor_type, actor_user_id, action)
VALUES ('00000000-0000-0000-0000-00000000000a', 'USER', '00000000-0000-0000-0000-0000000000a1', 'TEST');

SET ROLE test_app;

-- Audit is insert-only, even for the application role.
SELECT test_support.expect_error($$UPDATE audit_event SET action = 'X'$$, 'insert-only|permission denied');
SELECT test_support.expect_error($$DELETE FROM audit_event$$, 'permission denied');

-- No deletes on domain tables.
SELECT test_support.expect_error($$DELETE FROM artifact$$, 'permission denied');
SELECT test_support.expect_error($$DELETE FROM app_user$$, 'permission denied');
SELECT test_support.expect_error($$DELETE FROM user_role$$, 'permission denied');
SELECT test_support.expect_error($$DELETE FROM organization$$, 'permission denied');

-- Artifact provenance is immutable; lineage status may change.
SELECT test_support.expect_error(
    $$UPDATE artifact SET sha256 = repeat('b', 64) WHERE id = '00000000-0000-0000-0000-0000000000f1'$$,
    'immutable');
SELECT test_support.expect_error(
    $$UPDATE artifact SET classification = 'PUBLIC' WHERE id = '00000000-0000-0000-0000-0000000000f1'$$,
    'immutable');
UPDATE artifact SET lineage_status = 'ORIGINAL' WHERE id = '00000000-0000-0000-0000-0000000000f1';
SELECT test_support.check(
    (SELECT lineage_status = 'ORIGINAL' FROM artifact WHERE id = '00000000-0000-0000-0000-0000000000f1'),
    'lineage status update allowed');

-- Only the purge role may set purged_at.
SELECT test_support.expect_error(
    $$UPDATE artifact SET purged_at = now() WHERE id = '00000000-0000-0000-0000-0000000000f1'$$,
    'purge role');

-- Idempotency key is unique per organization.
SELECT test_support.expect_error($$
    INSERT INTO artifact (organization_id, artifact_type, sha256, storage_key, original_file_name, media_type,
                          size_bytes, classification, collected_at, collection_method, idempotency_key, created_by_type)
    VALUES ('00000000-0000-0000-0000-00000000000a', 'ATTACHMENT', repeat('c', 64), 'k', 'c.txt', 'text/plain', 1,
            'PUBLIC', now(), 'USER_UPLOAD', 'key-artifact-a', 'SYSTEM')$$,
    'artifact_idempotency_uk');

-- The same idempotency key in another organization is a different artifact.
INSERT INTO artifact (organization_id, artifact_type, sha256, storage_key, original_file_name, media_type,
                      size_bytes, classification, collected_at, collection_method, idempotency_key, created_by_type)
VALUES ('00000000-0000-0000-0000-00000000000b', 'ATTACHMENT', repeat('a', 64), 'k', 'a.txt', 'text/plain', 10,
        'INTERNAL', now(), 'USER_UPLOAD', 'key-artifact-a', 'SYSTEM');

-- Tenant-consistent keys: a creator from another organization is rejected.
SELECT test_support.expect_error($$
    INSERT INTO artifact (organization_id, artifact_type, sha256, storage_key, original_file_name, media_type,
                          size_bytes, classification, collected_at, collection_method, idempotency_key,
                          created_by_type, created_by_user_id)
    VALUES ('00000000-0000-0000-0000-00000000000a', 'ATTACHMENT', repeat('d', 64), 'k', 'd.txt', 'text/plain', 1,
            'PUBLIC', now(), 'USER_UPLOAD', 'key-cross-tenant', 'USER', '00000000-0000-0000-0000-0000000000b1')$$,
    'artifact_created_by_fk');

-- A role grant cannot join a user to another organization.
SELECT test_support.expect_error($$
    INSERT INTO user_role (organization_id, user_id, role)
    VALUES ('00000000-0000-0000-0000-00000000000a', '00000000-0000-0000-0000-0000000000b1', 'ANALYST')$$,
    'user_role_user_fk');

-- One active grant per user and role; revoke, then grant again.
INSERT INTO user_role (organization_id, user_id, role)
VALUES ('00000000-0000-0000-0000-00000000000a', '00000000-0000-0000-0000-0000000000a1', 'ANALYST');
SELECT test_support.expect_error($$
    INSERT INTO user_role (organization_id, user_id, role)
    VALUES ('00000000-0000-0000-0000-00000000000a', '00000000-0000-0000-0000-0000000000a1', 'ANALYST')$$,
    'user_role_active_uk');
UPDATE user_role SET revoked_at = now(), revoked_by_user_id = '00000000-0000-0000-0000-0000000000a1'
 WHERE user_id = '00000000-0000-0000-0000-0000000000a1' AND role = 'ANALYST';
INSERT INTO user_role (organization_id, user_id, role)
VALUES ('00000000-0000-0000-0000-00000000000a', '00000000-0000-0000-0000-0000000000a1', 'ANALYST');

-- Username rules.
SELECT test_support.expect_error($$
    INSERT INTO app_user (organization_id, username, password_hash)
    VALUES ('00000000-0000-0000-0000-00000000000a', 'Alice2', 'x')$$,
    'app_user_username_format_ck');
SELECT test_support.expect_error($$
    INSERT INTO app_user (organization_id, username, password_hash)
    VALUES ('00000000-0000-0000-0000-00000000000b', 'alice', 'x')$$,
    'app_user_username_uk');

-- The worker role cannot write platform tables.
RESET ROLE;
SET ROLE test_worker;
SELECT test_support.expect_error($$UPDATE artifact SET lineage_status = 'DERIVED'$$, 'permission denied');
SELECT test_support.expect_error($$SELECT * FROM app_user$$, 'permission denied');
SELECT test_support.expect_error($$INSERT INTO audit_event (actor_type, action) VALUES ('SYSTEM', 'X')$$, 'permission denied');

RESET ROLE;
ROLLBACK;
