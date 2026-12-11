package com.medsecure.job;

import com.medsecure.audit.AuditService;
import com.medsecure.common.ApiException;
import com.medsecure.common.Hashing;
import com.medsecure.common.MedSecureProperties;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Accepts worker results exactly once per job (ADR-021, LLD 3.3). Everything happens in one transaction
 * that starts by locking the job row, so concurrent or repeated submissions are serialized.
 */
@Service
public class JobResultService {

    /**
     * Outcome of a submission. {@code rejection} is set for 409 responses. Rejections are returned rather than
     * thrown so the transaction commits (for example the RESULT_CONFLICT audit event).
     */
    public record Accepted(UUID jobId, String state, boolean replay, String rejection) {
        static Accepted ok(UUID jobId, String state) { return new Accepted(jobId, state, false, null); }
    }

    private record LockedJob(UUID id, UUID organizationId, String jobType, int contractVersion, String state,
                             UUID leaseToken, int attempts, String resultDigest, UUID artifactId, String payload) {}

    private final JdbcClient jdbc;
    private final ObjectMapper json;
    private final ResultSchemaValidator validator;
    private final AuditService audit;
    private final MedSecureProperties properties;
    private final Map<String, JobHandler> handlers;

    public JobResultService(JdbcClient jdbc, ObjectMapper json, ResultSchemaValidator validator, AuditService audit,
                            MedSecureProperties properties, List<JobHandler> handlers) {
        this.jdbc = jdbc;
        this.json = json;
        this.validator = validator;
        this.audit = audit;
        this.properties = properties;
        this.handlers = handlers.stream()
            .collect(Collectors.toMap(h -> h.jobType() + "/" + h.contractVersion(), Function.identity()));
    }

    @Transactional
    public Accepted submit(UUID jobId, JobSubmission s) {
        if (!jobId.equals(s.jobId())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "JOB_ID_MISMATCH", "Path and body job IDs differ");
        }
        String digest = Hashing.sha256Hex(s.resultDocument());
        if (!digest.equals(s.resultDigest())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "DIGEST_MISMATCH", "resultDigest does not match resultDocument");
        }

        LockedJob job = lock(jobId).orElseThrow(() -> ApiException.notFound("Job"));
        boolean finished = List.of("SUCCEEDED", "PARTIAL", "FAILED").contains(job.state());
        boolean sameLease = s.leaseToken().equals(job.leaseToken());

        if (finished && sameLease) {
            if (digest.equals(job.resultDigest())) {
                return new Accepted(jobId, job.state(), true, null);            // replayed duplicate
            }
            audit.bySystem(job.organizationId(), "JOB_RESULT_CONFLICT", "processing_job", jobId,
                           Map.of("resultDigest", Map.of("old", String.valueOf(job.resultDigest()), "new", digest)),
                           "different result for a finished attempt");
            return new Accepted(jobId, job.state(), false, "RESULT_CONFLICT");
        }
        if (!"RUNNING".equals(job.state()) || !sameLease || s.attempt() != job.attempts()) {
            return new Accepted(jobId, job.state(), false, "STALE_LEASE");
        }

        // From here the submission belongs to the current attempt.
        if (s.resultDocument().getBytes(StandardCharsets.UTF_8).length > properties.jobs().maxResultBytes()) {
            return fail(job, digest, "RESULT_TOO_LARGE", "Result exceeds the size limit");
        }
        if (s.contractVersion() != job.contractVersion()) {
            return fail(job, digest, "RESULT_INVALID", "Unexpected contract version " + s.contractVersion());
        }

        if (s.outcome() == JobSubmission.Outcome.FAILED) {
            String code = s.error() == null ? "WORKER_FAILED" : s.error().code();
            String message = s.error() == null ? null : s.error().message();
            if (s.error() != null && s.error().retryable()) {
                String newState = jdbc.sql("SELECT requeue_or_fail_job(:id, :code, :message)::text")
                    .param("id", jobId).param("code", code).param("message", message)
                    .query(String.class).single();
                audit.bySystem(job.organizationId(), "JOB_RETRY_SCHEDULED", "processing_job", jobId,
                               AuditService.change("state", "RUNNING", newState), code);
                return Accepted.ok(jobId, newState);
            }
            return fail(job, digest, code, message);
        }

        JsonNode document;
        try {
            document = json.readTree(s.resultDocument());
        } catch (JacksonException e) {
            return fail(job, digest, "RESULT_INVALID", "resultDocument is not valid JSON");
        }
        if (!validator.isSupported(job.jobType(), job.contractVersion())) {
            return fail(job, digest, "UNSUPPORTED_JOB_TYPE", "No result schema for " + job.jobType());
        }
        List<String> problems = validator.validate(job.jobType(), job.contractVersion(), document);
        if (!problems.isEmpty()) {
            return fail(job, digest, "RESULT_INVALID", String.join("; ", problems));
        }
        JobHandler handler = handlers.get(job.jobType() + "/" + job.contractVersion());
        if (handler == null) {
            return fail(job, digest, "UNSUPPORTED_JOB_TYPE", "No handler for " + job.jobType());
        }

        JsonNode summary;
        try {
            summary = handler.apply(new JobHandler.JobContext(job.id(), job.organizationId(), job.artifactId(),
                                                              json.readTree(job.payload())), document.path("result"));
        } catch (ApiException e) {
            return fail(job, digest, e.code(), e.getMessage());
        }

        for (JsonNode err : document.path("recordErrors")) {
            jdbc.sql("""
                    INSERT INTO processing_job_record_error (organization_id, job_id, record_ref, code, message)
                    VALUES (:org, :job, :ref, :code, :message)
                    """)
                .param("org", job.organizationId()).param("job", jobId)
                .param("ref", err.path("recordRef").asString()).param("code", err.path("code").asString())
                .param("message", err.path("message").asString()).update();
        }

        String finalState = s.outcome() == JobSubmission.Outcome.PARTIAL ? "PARTIAL" : "SUCCEEDED";
        jdbc.sql("""
                UPDATE processing_job
                   SET state = CAST(:state AS job_state), finished_at = now(), result_digest = :digest,
                       result_summary = CAST(:summary AS jsonb), warnings = CAST(:warnings AS jsonb),
                       last_error_code = NULL, last_error = NULL, lease_expires_at = NULL
                 WHERE id = :id
                """)
            .param("state", finalState).param("digest", digest)
            .param("summary", json.writeValueAsString(summary))
            .param("warnings", json.writeValueAsString(document.path("warnings")))
            .param("id", jobId).update();
        audit.bySystem(job.organizationId(), "JOB_FINISHED", "processing_job", jobId,
                       AuditService.change("state", "RUNNING", finalState),
                       s.processor().name() + " " + s.processor().version());
        return Accepted.ok(jobId, finalState);
    }

    /** Final, non-retryable failure. The lease token is kept so a replay of this submission is recognized. */
    private Accepted fail(LockedJob job, String digest, String code, String message) {
        jdbc.sql("""
                UPDATE processing_job
                   SET state = 'FAILED', finished_at = now(), result_digest = :digest,
                       last_error_code = :code, last_error = :message, lease_expires_at = NULL
                 WHERE id = :id
                """)
            .param("digest", digest).param("code", code).param("message", truncate(message)).param("id", job.id())
            .update();
        audit.bySystem(job.organizationId(), "JOB_FAILED", "processing_job", job.id(),
                       AuditService.change("state", "RUNNING", "FAILED"), code);
        return Accepted.ok(job.id(), "FAILED");
    }

    private Optional<LockedJob> lock(UUID jobId) {
        return jdbc.sql("""
                SELECT id, organization_id, job_type, contract_version, state::text, lease_token, attempts,
                       result_digest, artifact_id, payload::text
                  FROM processing_job WHERE id = :id FOR UPDATE
                """)
            .param("id", jobId)
            .query((rs, i) -> new LockedJob(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3),
                rs.getInt(4), rs.getString(5), rs.getObject(6, UUID.class), rs.getInt(7), rs.getString(8),
                rs.getObject(9, UUID.class), rs.getString(10)))
            .optional();
    }

    private static String truncate(String s) {
        return s == null ? null : (s.length() > 2000 ? s.substring(0, 2000) : s);
    }
}
