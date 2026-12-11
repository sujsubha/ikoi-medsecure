package com.medsecure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpSession;
import tools.jackson.databind.JsonNode;

/** TEST_STRATEGY: a second organization's data is invisible; clearance and idempotency are enforced. */
class TenantIsolationIT extends AbstractIntegrationTest {

    @Test
    void anotherOrganizationCannotSeeArtifactsOrJobs() throws Exception {
        String alice = createUser("Org A " + suffix, "alice-" + suffix, "ANALYST", "INTERNAL");
        String bob = createUser("Org B " + suffix, "bob-" + suffix, "ANALYST", "RESTRICTED");

        MockHttpSession aliceSession = login(alice);
        JsonNode uploaded = upload(aliceSession, "hello", "INTERNAL", "upload-" + suffix, 202);
        String artifactId = uploaded.path("artifact").path("id").asString();
        String jobId = uploaded.path("jobId").asString();

        MockHttpSession bobSession = login(bob);
        mvc.perform(get("/api/v1/artifacts/" + artifactId).session(bobSession)).andExpect(status().isNotFound());
        mvc.perform(get("/api/v1/artifacts/" + artifactId + "/content").session(bobSession)).andExpect(status().isNotFound());
        mvc.perform(get("/api/v1/jobs/" + jobId).session(bobSession)).andExpect(status().isNotFound());

        mvc.perform(get("/api/v1/artifacts/" + artifactId).session(aliceSession)).andExpect(status().isOk());
    }

    @Test
    void repeatedIdempotencyKeyReturnsTheOriginalArtifact() throws Exception {
        MockHttpSession session = login(createUser("Org C " + suffix, "carol-" + suffix, "ANALYST", "INTERNAL"));
        JsonNode first = upload(session, "same bytes", "INTERNAL", "repeat-" + suffix, 202);
        JsonNode second = upload(session, "same bytes", "INTERNAL", "repeat-" + suffix, 200);
        assertThat(second.path("artifact").path("id").asString()).isEqualTo(first.path("artifact").path("id").asString());
        assertThat(second.path("created").asBoolean()).isFalse();
    }

    @Test
    void cannotUploadAboveClearance() throws Exception {
        MockHttpSession session = login(createUser("Org D " + suffix, "dave-" + suffix, "ANALYST", "INTERNAL"));
        upload(session, "secret", "RESTRICTED", "restricted-" + suffix, 403);
    }

    @Test
    void unauthenticatedRequestsAreRejected() throws Exception {
        mvc.perform(get("/api/v1/me")).andExpect(status().isUnauthorized());
    }
}
