package com.medsecure.job;

import com.medsecure.audit.AuditService;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** Recovers jobs whose lease expired (crashed or hung worker): re-queue with backoff, or fail (LLD 3.7). */
@Component
public class JobSweeper {

    private static final Logger log = LoggerFactory.getLogger(JobSweeper.class);

    private record Swept(UUID jobId, UUID organizationId, String newState) {}

    private final JdbcClient jdbc;
    private final AuditService audit;

    public JobSweeper(JdbcClient jdbc, AuditService audit) {
        this.jdbc = jdbc;
        this.audit = audit;
    }

    @Scheduled(fixedDelayString = "${medsecure.jobs.sweep-interval:PT30S}", initialDelayString = "PT10S")
    @Transactional
    public void sweep() {
        var swept = jdbc.sql("SELECT job_id, organization_id, new_state::text FROM sweep_expired_jobs()")
            .query((rs, i) -> new Swept(rs.getObject(1, UUID.class), rs.getObject(2, UUID.class), rs.getString(3)))
            .list();
        for (Swept s : swept) {
            audit.bySystem(s.organizationId(), "JOB_LEASE_EXPIRED", "processing_job", s.jobId(),
                           AuditService.change("state", "RUNNING", s.newState()), "sweeper");
        }
        if (!swept.isEmpty()) {
            log.warn("Recovered {} job(s) with expired leases", swept.size());
        }
    }
}
