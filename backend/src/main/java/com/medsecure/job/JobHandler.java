package com.medsecure.job;

import java.util.UUID;
import tools.jackson.databind.JsonNode;

/**
 * Applies an accepted, schema-valid job result to the domain tables, inside the result transaction.
 * One handler per (job type, contract version). Handlers must be deterministic.
 */
public interface JobHandler {

    record JobContext(UUID jobId, UUID organizationId, UUID artifactId, JsonNode payload) {}

    String jobType();

    int contractVersion();

    /** Writes domain rows and returns a small summary stored on the job. */
    JsonNode apply(JobContext job, JsonNode result);
}
