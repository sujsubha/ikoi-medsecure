package com.medsecure.job;

import com.medsecure.common.ApiException;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import java.util.UUID;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Worker-only endpoint (service token). Not proxied by the frontend. */
@RestController
@RequestMapping("/internal/v1/jobs")
public class InternalJobController {

    private final JobResultService results;

    public InternalJobController(JobResultService results) {
        this.results = results;
    }

    @PostMapping("/{jobId}/result")
    public JobResultService.Accepted submit(@PathVariable UUID jobId, @Valid @RequestBody JobSubmission submission) {
        JobResultService.Accepted accepted = results.submit(jobId, submission);
        if (accepted.rejection() != null) {
            // Thrown after the service transaction committed, so its audit events persist.
            throw new ApiException(HttpStatus.CONFLICT, accepted.rejection(), switch (accepted.rejection()) {
                case "RESULT_CONFLICT" -> "A different result was already accepted for this attempt";
                default -> "The lease is no longer valid";
            });
        }
        return accepted;
    }
}
