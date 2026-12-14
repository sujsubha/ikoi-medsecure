package com.medsecure.job;

import com.medsecure.audit.AuditService;
import com.medsecure.common.ApiException;
import com.medsecure.identity.MedSecureUser;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

/** Creates and reads jobs, and handles user commands (cancel, re-run). LLD section 3. */
@Service
public class JobService {

    public record RecordError(String recordRef, String code, String message) {}

    public record JobView(UUID id, String jobType, int contractVersion, String state, int attempts, int maxAttempts,
                          UUID artifactId, String lastErrorCode, String lastError, Object resultSummary,
                          Object warnings, List<RecordError> recordErrors, UUID supersedesJobId,
                          OffsetDateTime createdAt, OffsetDateTime startedAt, OffsetDateTime finishedAt) {

        /** Changes whenever the state or attempt changes; used for If-Match on commands. */
        public String etag() {
            return "\"" + state + "-" + attempts + "-" + (finishedAt == null ? "0" : finishedAt.toInstant().toEpochMilli()) + "\"";
        }
    }

    private final JdbcClient jdbc;
    private final AuditService audit;
    private final ObjectMapper json;

    public JobService(JdbcClient jdbc, AuditService audit, ObjectMapper json) {
        this.jdbc = jdbc;
        this.audit = audit;
        this.json = json;
    }

    /** Enqueues a job, idempotent on (organization, job type, idempotency key). Returns the job ID. */
    @Transactional
    public UUID enqueue(MedSecureUser user, String jobType, int contractVersion, UUID artifactId,
                        Map<String, ?> payload, String idempotencyKey) {
        return insert(user, jobType, contractVersion, artifactId, payload, idempotencyKey, null);
    }

    public JobView get(MedSecureUser user, UUID jobId) {
        return find(user.organizationId(), jobId).orElseThrow(() -> ApiException.notFound("Job"));
    }

    @Transactional
    public JobView cancel(MedSecureUser user, UUID jobId, String ifMatch) {
        JobView current = lockedView(user, jobId);
        requireMatch(current, ifMatch);
        if (!current.state().equals("QUEUED") && !current.state().equals("RUNNING")) {
            throw new ApiException(HttpStatus.CONFLICT, "JOB_NOT_CANCELLABLE", "Only queued or running jobs can be cancelled");
        }
        // Clearing the lease token makes the worker's next heartbeat fail and any late result stale.
        jdbc.sql("""
                UPDATE processing_job
                   SET state = 'CANCELLED', finished_at = now(), lease_owner = NULL, lease_token = NULL,
                       lease_expires_at = NULL, last_error_code = 'CANCELLED'
                 WHERE id = :id AND organization_id = :org
                """)
            .param("id", jobId).param("org", user.organizationId()).update();
        audit.byUser(user, "JOB_CANCELLED", "processing_job", jobId,
                     AuditService.change("state", current.state(), "CANCELLED"), null);
        return get(user, jobId);
    }

    /** Creates a new job that supersedes a PARTIAL, FAILED or CANCELLED one. */
    @Transactional
    public JobView rerun(MedSecureUser user, UUID jobId, String ifMatch) {
        JobView current = lockedView(user, jobId);
        requireMatch(current, ifMatch);
        if (!List.of("PARTIAL", "FAILED", "CANCELLED").contains(current.state())) {
            throw new ApiException(HttpStatus.CONFLICT, "JOB_NOT_RERUNNABLE", "Only partial, failed or cancelled jobs can be re-run");
        }
        String payload = jdbc.sql("SELECT payload::text FROM processing_job WHERE id = :id")
            .param("id", jobId).query(String.class).single();
        @SuppressWarnings("unchecked")
        Map<String, Object> payloadMap = json.readValue(payload, Map.class);
        UUID newId = insert(user, current.jobType(), current.contractVersion(), current.artifactId(), payloadMap,
                            "rerun:" + jobId + ":" + UUID.randomUUID(), jobId);
        return get(user, newId);
    }

    Optional<JobView> find(UUID organizationId, UUID jobId) {
        List<RecordError> errors = jdbc.sql("""
                SELECT record_ref, code, message FROM processing_job_record_error
                 WHERE organization_id = :org AND job_id = :id ORDER BY created_at LIMIT 500
                """)
            .param("org", organizationId).param("id", jobId)
            .query((rs, i) -> new RecordError(rs.getString(1), rs.getString(2), rs.getString(3))).list();
        return jdbc.sql("""
                SELECT id, job_type, contract_version, state::text, attempts, max_attempts, artifact_id,
                       last_error_code, last_error, result_summary::text, warnings::text, supersedes_job_id,
                       created_at, started_at, finished_at
                  FROM processing_job WHERE id = :id AND organization_id = :org
                """)
            .param("id", jobId).param("org", organizationId)
            .query((rs, i) -> new JobView(rs.getObject(1, UUID.class), rs.getString(2), rs.getInt(3), rs.getString(4),
                rs.getInt(5), rs.getInt(6), rs.getObject(7, UUID.class), rs.getString(8), rs.getString(9),
                parse(rs.getString(10)), parse(rs.getString(11)), errors, rs.getObject(12, UUID.class),
                rs.getObject(13, OffsetDateTime.class), rs.getObject(14, OffsetDateTime.class),
                rs.getObject(15, OffsetDateTime.class)))
            .optional();
    }

    private UUID insert(MedSecureUser user, String jobType, int contractVersion, UUID artifactId,
                        Map<String, ?> payload, String idempotencyKey, UUID supersedes) {
        Optional<UUID> created = jdbc.sql("""
                INSERT INTO processing_job (organization_id, job_type, contract_version, payload, artifact_id,
                                            idempotency_key, supersedes_job_id, created_by_type, created_by_user_id)
                VALUES (:org, :type, :version, CAST(:payload AS jsonb), :artifact, :idem, :supersedes, 'USER', :user)
                ON CONFLICT (organization_id, job_type, idempotency_key) DO NOTHING
                RETURNING id
                """)
            .param("org", user.organizationId()).param("type", jobType).param("version", contractVersion)
            .param("payload", json.writeValueAsString(payload)).param("artifact", artifactId)
            .param("idem", idempotencyKey).param("supersedes", supersedes).param("user", user.id())
            .query(UUID.class).optional();
        if (created.isPresent()) {
            audit.byUser(user, "JOB_ENQUEUED", "processing_job", created.get(),
                         Map.of("jobType", Map.of("new", jobType)), supersedes == null ? null : "re-run of " + supersedes);
            return created.get();
        }
        return jdbc.sql("""
                SELECT id FROM processing_job WHERE organization_id = :org AND job_type = :type AND idempotency_key = :idem
                """)
            .param("org", user.organizationId()).param("type", jobType).param("idem", idempotencyKey)
            .query(UUID.class).single();
    }

    private JobView lockedView(MedSecureUser user, UUID jobId) {
        jdbc.sql("SELECT id FROM processing_job WHERE id = :id AND organization_id = :org FOR UPDATE")
            .param("id", jobId).param("org", user.organizationId())
            .query(UUID.class).optional().orElseThrow(() -> ApiException.notFound("Job"));
        return get(user, jobId);
    }

    private static void requireMatch(JobView current, String ifMatch) {
        if (ifMatch == null) {
            throw new ApiException(HttpStatus.PRECONDITION_REQUIRED, "IF_MATCH_REQUIRED", "If-Match header is required");
        }
        if (!ifMatch.equals(current.etag())) {
            throw new ApiException(HttpStatus.PRECONDITION_FAILED, "STALE_ETAG", "The job changed; reload and retry");
        }
    }

    private Object parse(String jsonText) {
        return jsonText == null ? null : json.readValue(jsonText, Object.class);
    }
}
