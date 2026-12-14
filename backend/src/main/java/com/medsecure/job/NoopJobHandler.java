package com.medsecure.job;

import com.medsecure.common.ApiException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * NOOP (M0): the worker re-reads the uploaded artifact from read-only storage and confirms its SHA-256.
 * It proves the job pipeline end to end and doubles as an integrity check. No domain rows are written.
 */
@Component
public class NoopJobHandler implements JobHandler {

    @Override
    public String jobType() {
        return "NOOP";
    }

    @Override
    public int contractVersion() {
        return 1;
    }

    @Override
    public JsonNode apply(JobContext job, JsonNode result) {
        String expected = job.payload().path("sha256").asString();
        String observed = result.path("observedSha256").asString();
        if (!expected.equals(observed)) {
            // A schema-valid result that contradicts the payload is rejected as invalid.
            throw new ApiException(HttpStatus.UNPROCESSABLE_ENTITY, "RESULT_INVALID",
                                   "Result digest does not match the artifact digest");
        }
        return result;
    }
}
