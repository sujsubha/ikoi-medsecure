package com.medsecure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.medsecure.common.Hashing;
import com.medsecure.job.JobSweeper;
import java.sql.Connection;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.JsonNode;

/** TEST_STRATEGY section 5: the job contract (ADR-021) through the real endpoint and database roles. */
class JobResultContractIT extends AbstractIntegrationTest {

    private record Claim(UUID jobId, int attempt, UUID leaseToken, String sha256) {}

    @Autowired
    JobSweeper sweeper;

    @Test
    void acceptsOnceReplaysIdempotentlyAndRejectsConflicts() throws Exception {
        MockHttpSession session = login(createUser("Jobs " + suffix, "erin-" + suffix, "ANALYST", "INTERNAL"));
        upload(session, "job content " + suffix, "INTERNAL", "job-" + suffix, 202);
        Claim claim = claimNext();

        String document = resultDocument(claim.sha256());
        submit(claim, document, "SUCCEEDED").andExpect(status().isOk())
            .andExpect(jsonPath("$.state").value("SUCCEEDED")).andExpect(jsonPath("$.replay").value(false));

        // Same attempt, same result: idempotent replay.
        submit(claim, document, "SUCCEEDED").andExpect(status().isOk()).andExpect(jsonPath("$.replay").value(true));

        // Same attempt, different result: rejected and audited.
        submit(claim, resultDocument("0".repeat(64)), "SUCCEEDED")
            .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("RESULT_CONFLICT"));
        try (Connection c = ownerConnection()) {
            var rs = c.createStatement().executeQuery(
                "SELECT count(*) FROM audit_event WHERE action = 'JOB_RESULT_CONFLICT' AND entity_id = '" + claim.jobId() + "'");
            rs.next();
            assertThat(rs.getInt(1)).isEqualTo(1);
        }
    }

    @Test
    void lateResultAfterLeaseExpiryIsStale() throws Exception {
        MockHttpSession session = login(createUser("Stale " + suffix, "frank-" + suffix, "ANALYST", "INTERNAL"));
        upload(session, "stale content " + suffix, "INTERNAL", "stale-" + suffix, 202);
        Claim claim = claimNext();

        try (Connection c = ownerConnection()) {
            c.createStatement().executeUpdate(
                "UPDATE processing_job SET lease_expires_at = now() - interval '1 second' WHERE id = '" + claim.jobId() + "'");
        }
        sweeper.sweep();

        submit(claim, resultDocument(claim.sha256()), "SUCCEEDED")
            .andExpect(status().isConflict()).andExpect(jsonPath("$.code").value("STALE_LEASE"));
    }

    @Test
    void schemaInvalidResultFailsTheJob() throws Exception {
        MockHttpSession session = login(createUser("Invalid " + suffix, "grace-" + suffix, "ANALYST", "INTERNAL"));
        upload(session, "invalid content " + suffix, "INTERNAL", "invalid-" + suffix, 202);
        Claim claim = claimNext();

        String missingField = "{\"result\":{\"sizeBytes\":1},\"recordErrors\":[],\"warnings\":[]}";
        submit(claim, missingField, "SUCCEEDED").andExpect(status().isOk()).andExpect(jsonPath("$.state").value("FAILED"));
    }

    @Test
    void requestsWithoutTheServiceTokenAreRejected() throws Exception {
        mvc.perform(post("/internal/v1/jobs/" + UUID.randomUUID() + "/result")
                .contentType(MediaType.APPLICATION_JSON).content("{}"))
            .andExpect(status().isUnauthorized());
    }

    /** Claims the oldest queued job as the worker role would. */
    private Claim claimNext() throws Exception {
        UUID token = UUID.randomUUID();
        try (Connection c = workerConnection()) {
            var ps = c.prepareStatement("SELECT id, attempts, payload::text FROM claim_job('it-worker', ARRAY['NOOP'], ?)");
            ps.setObject(1, token);
            var rs = ps.executeQuery();
            assertThat(rs.next()).as("a job was claimable").isTrue();
            JsonNode payload = json.readTree(rs.getString(3));
            return new Claim(rs.getObject(1, UUID.class), rs.getInt(2), token, payload.path("sha256").asString());
        }
    }

    private String resultDocument(String sha256) {
        return json.writeValueAsString(Map.of(
            "result", Map.of("observedSha256", sha256, "sizeBytes", 1),
            "recordErrors", java.util.List.of(),
            "warnings", java.util.List.of()));
    }

    private ResultActions submit(Claim claim, String document, String outcome) throws Exception {
        Map<String, Object> body = Map.of(
            "jobId", claim.jobId().toString(),
            "attempt", claim.attempt(),
            "leaseToken", claim.leaseToken().toString(),
            "contractVersion", 1,
            "outcome", outcome,
            "processor", Map.of("name", "it-test", "version", "1"),
            "resultDocument", document,
            "resultDigest", Hashing.sha256Hex(document));
        return mvc.perform(post("/internal/v1/jobs/" + claim.jobId() + "/result")
            .header("Authorization", "Bearer " + SERVICE_TOKEN)
            .contentType(MediaType.APPLICATION_JSON)
            .content(json.writeValueAsString(body)));
    }
}
