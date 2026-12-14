package com.medsecure.job;

import com.medsecure.identity.MedSecureUser;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/jobs")
public class JobController {

    private final JobService jobs;

    public JobController(JobService jobs) {
        this.jobs = jobs;
    }

    @GetMapping("/{jobId}")
    public ResponseEntity<JobService.JobView> get(@AuthenticationPrincipal MedSecureUser user, @PathVariable UUID jobId) {
        JobService.JobView view = jobs.get(user, jobId);
        return ResponseEntity.ok().header(HttpHeaders.ETAG, view.etag()).body(view);
    }

    @PostMapping("/{jobId}/cancel")
    public ResponseEntity<JobService.JobView> cancel(@AuthenticationPrincipal MedSecureUser user, @PathVariable UUID jobId,
                                                     @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch) {
        JobService.JobView view = jobs.cancel(user, jobId, ifMatch);
        return ResponseEntity.ok().header(HttpHeaders.ETAG, view.etag()).body(view);
    }

    @PostMapping("/{jobId}/rerun")
    public ResponseEntity<JobService.JobView> rerun(@AuthenticationPrincipal MedSecureUser user, @PathVariable UUID jobId,
                                                    @RequestHeader(value = HttpHeaders.IF_MATCH, required = false) String ifMatch) {
        JobService.JobView view = jobs.rerun(user, jobId, ifMatch);
        return ResponseEntity.accepted().header(HttpHeaders.ETAG, view.etag()).body(view);
    }
}
