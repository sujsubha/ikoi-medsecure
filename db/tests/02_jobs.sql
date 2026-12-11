-- Job queue rules (ADR-021): claiming, leases, worker limits, recovery, finishing.
BEGIN;
SELECT test_support.seed();

INSERT INTO processing_job (id, organization_id, job_type, contract_version, payload, artifact_id,
                            idempotency_key, max_attempts, created_by_type)
VALUES ('00000000-0000-0000-0000-0000000000c1', '00000000-0000-0000-0000-00000000000a', 'NOOP', 1,
        '{"artifactId": "00000000-0000-0000-0000-0000000000f1"}', '00000000-0000-0000-0000-0000000000f1',
        'job-1', 2, 'SYSTEM');

-- A job cannot reference another organization's artifact.
SELECT test_support.expect_error($$
    INSERT INTO processing_job (organization_id, job_type, contract_version, artifact_id, idempotency_key, created_by_type)
    VALUES ('00000000-0000-0000-0000-00000000000b', 'NOOP', 1, '00000000-0000-0000-0000-0000000000f1', 'x', 'SYSTEM')$$,
    'processing_job_artifact_fk');

-- Idempotent enqueue: the same key in one organization is rejected.
SELECT test_support.expect_error($$
    INSERT INTO processing_job (organization_id, job_type, contract_version, idempotency_key, created_by_type)
    VALUES ('00000000-0000-0000-0000-00000000000a', 'NOOP', 1, 'job-1', 'SYSTEM')$$,
    'processing_job_idempotency_uk');

-- A RUNNING job must carry a lease.
SELECT test_support.expect_error($$
    INSERT INTO processing_job (organization_id, job_type, contract_version, idempotency_key, state, created_by_type)
    VALUES ('00000000-0000-0000-0000-00000000000a', 'NOOP', 1, 'job-bad', 'RUNNING', 'SYSTEM')$$,
    'processing_job_running_lease_ck');

-- ---------------------------------------------------------------- worker
SET ROLE test_worker;

-- Claim returns the job with a fresh lease.
CREATE TEMP TABLE claimed AS
    SELECT * FROM claim_job('worker-1', ARRAY['NOOP'], '11111111-1111-1111-1111-111111111111');
SELECT test_support.check((SELECT count(*) = 1 FROM claimed), 'one job claimed');
SELECT test_support.check((SELECT attempts = 1 FROM claimed), 'attempts incremented');
SELECT test_support.check(
    (SELECT state = 'RUNNING' AND lease_owner = 'worker-1' FROM processing_job
      WHERE id = '00000000-0000-0000-0000-0000000000c1'),
    'job is RUNNING under worker-1');

-- Nothing else is claimable.
SELECT test_support.check(
    (SELECT count(*) = 0 FROM claim_job('worker-2', ARRAY['NOOP'], '22222222-2222-2222-2222-222222222222')),
    'no second claim');

-- Heartbeats: right token extends, wrong token does not.
SELECT test_support.check(extend_lease('00000000-0000-0000-0000-0000000000c1', '11111111-1111-1111-1111-111111111111'),
                          'heartbeat with the right token succeeds');
SELECT test_support.check(NOT extend_lease('00000000-0000-0000-0000-0000000000c1', '22222222-2222-2222-2222-222222222222'),
                          'heartbeat with a wrong token fails');

-- The worker cannot finish, re-lease, or touch other columns.
SELECT test_support.expect_error(
    $$UPDATE processing_job SET state = 'SUCCEEDED' WHERE id = '00000000-0000-0000-0000-0000000000c1'$$,
    'only claim a queued job or extend its own lease|permission denied');
SELECT test_support.expect_error(
    $$UPDATE processing_job SET lease_token = gen_random_uuid() WHERE id = '00000000-0000-0000-0000-0000000000c1'$$,
    'only claim a queued job or extend its own lease');
SELECT test_support.expect_error(
    $$UPDATE processing_job SET payload = '{}' WHERE id = '00000000-0000-0000-0000-0000000000c1'$$,
    'permission denied');
SELECT test_support.expect_error(
    $$INSERT INTO processing_job (organization_id, job_type, contract_version, idempotency_key, created_by_type)
      VALUES ('00000000-0000-0000-0000-00000000000a', 'NOOP', 1, 'w', 'SYSTEM')$$,
    'permission denied');
SELECT test_support.expect_error($$SELECT * FROM sweep_expired_jobs()$$, 'permission denied');
SELECT test_support.expect_error(
    $$SELECT requeue_or_fail_job('00000000-0000-0000-0000-0000000000c1', 'X', 'x')$$, 'permission denied');
RESET ROLE;

-- ---------------------------------------------------------------- recovery
-- Simulate a crashed worker: the lease expires (done as the owner, bypassing the guard).
UPDATE processing_job SET lease_expires_at = now() - interval '1 second'
 WHERE id = '00000000-0000-0000-0000-0000000000c1';

SET ROLE test_app;
CREATE TEMP TABLE swept1 AS SELECT * FROM sweep_expired_jobs();
SELECT test_support.check((SELECT count(*) = 1 AND bool_and(new_state = 'QUEUED') FROM swept1),
                          'first expiry re-queues');
SELECT test_support.check(
    (SELECT state = 'QUEUED' AND lease_token IS NULL AND available_at > now()
            AND last_error_code = 'LEASE_EXPIRED' AND finished_at IS NULL
       FROM processing_job WHERE id = '00000000-0000-0000-0000-0000000000c1'),
    'requeued with backoff and no lease');
RESET ROLE;

-- Backoff not yet elapsed: not claimable.
SET ROLE test_worker;
SELECT test_support.check(
    (SELECT count(*) = 0 FROM claim_job('worker-1', ARRAY['NOOP'], '33333333-3333-3333-3333-333333333333')),
    'backoff respected');
RESET ROLE;

UPDATE processing_job SET available_at = now() WHERE id = '00000000-0000-0000-0000-0000000000c1';
SET ROLE test_worker;
SELECT test_support.check(
    (SELECT attempts = 2 FROM claim_job('worker-1', ARRAY['NOOP'], '44444444-4444-4444-4444-444444444444')),
    'second attempt claimed');
RESET ROLE;

UPDATE processing_job SET lease_expires_at = now() - interval '1 second'
 WHERE id = '00000000-0000-0000-0000-0000000000c1';
SET ROLE test_app;
CREATE TEMP TABLE swept2 AS SELECT * FROM sweep_expired_jobs();
SELECT test_support.check((SELECT bool_and(new_state = 'FAILED') FROM swept2), 'exhausted attempts fail');
SELECT test_support.check(
    (SELECT state = 'FAILED' AND last_error_code = 'ATTEMPTS_EXHAUSTED' AND finished_at IS NOT NULL
       FROM processing_job WHERE id = '00000000-0000-0000-0000-0000000000c1'),
    'failed job is finished');

-- ---------------------------------------------------------------- finishing (as the application)
INSERT INTO processing_job (id, organization_id, job_type, contract_version, idempotency_key, created_by_type)
VALUES ('00000000-0000-0000-0000-0000000000c2', '00000000-0000-0000-0000-00000000000a', 'NOOP', 1, 'job-2', 'SYSTEM');
RESET ROLE;

SET ROLE test_worker;
SELECT 1 FROM claim_job('worker-1', ARRAY['NOOP'], '55555555-5555-5555-5555-555555555555');
RESET ROLE;

SET ROLE test_app;
-- SUCCEEDED requires a digest and finished_at.
SELECT test_support.expect_error(
    $$UPDATE processing_job SET state = 'SUCCEEDED', finished_at = now() WHERE id = '00000000-0000-0000-0000-0000000000c2'$$,
    'processing_job_digest_ck');
SELECT test_support.expect_error(
    $$UPDATE processing_job SET state = 'SUCCEEDED', result_digest = repeat('e', 64) WHERE id = '00000000-0000-0000-0000-0000000000c2'$$,
    'processing_job_finished_ck');
UPDATE processing_job SET state = 'SUCCEEDED', result_digest = repeat('e', 64), finished_at = now()
 WHERE id = '00000000-0000-0000-0000-0000000000c2';

-- A retryable failure on a running job is re-queued by requeue_or_fail_job (covered above via the sweeper);
-- a finished job is untouched.
SELECT test_support.check(requeue_or_fail_job('00000000-0000-0000-0000-0000000000c2', 'X', 'x') IS NULL,
                          'finished jobs are not re-queued');

-- Record errors are insert-only and tenant-consistent.
INSERT INTO processing_job_record_error (organization_id, job_id, record_ref, code, message)
VALUES ('00000000-0000-0000-0000-00000000000a', '00000000-0000-0000-0000-0000000000c2', 'component[3]', 'BAD', 'bad');
SELECT test_support.expect_error($$UPDATE processing_job_record_error SET code = 'X'$$, 'permission denied|insert-only');
SELECT test_support.expect_error($$
    INSERT INTO processing_job_record_error (organization_id, job_id, record_ref, code, message)
    VALUES ('00000000-0000-0000-0000-00000000000b', '00000000-0000-0000-0000-0000000000c2', 'r', 'C', 'm')$$,
    'processing_job_record_error_job_fk');

-- No deletes.
SELECT test_support.expect_error($$DELETE FROM processing_job$$, 'permission denied');

RESET ROLE;
ROLLBACK;
