package com.medsecure.identity;

import com.medsecure.audit.AuditService;
import com.medsecure.common.MedSecureProperties;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * Development seed (profile "dev"): one organization with an analyst, a reviewer and an admin,
 * so separation of duties can be demonstrated (ADR-011). Runs only when no organization exists.
 */
@Component
@Profile("dev")
public class SeedDataRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(SeedDataRunner.class);

    private record SeedUser(String username, String clearance, List<String> roles) {}

    private static final List<SeedUser> USERS = List.of(
        new SeedUser("analyst", "INTERNAL", List.of("ANALYST")),
        new SeedUser("reviewer", "RESTRICTED", List.of("ANALYST", "REVIEWER")),
        new SeedUser("admin", "RESTRICTED", List.of("ADMIN")));

    private final JdbcClient jdbc;
    private final PasswordEncoder encoder;
    private final MedSecureProperties properties;
    private final AuditService audit;

    public SeedDataRunner(JdbcClient jdbc, PasswordEncoder encoder, MedSecureProperties properties, AuditService audit) {
        this.jdbc = jdbc;
        this.encoder = encoder;
        this.properties = properties;
        this.audit = audit;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        Integer orgs = jdbc.sql("SELECT count(*) FROM organization").query(Integer.class).single();
        if (orgs > 0) {
            return;
        }
        String password = properties.seed() == null ? null : properties.seed().password();
        if (password == null || password.length() < 12) {
            throw new IllegalStateException("MEDSECURE_SEED_PASSWORD (12+ characters) is required to seed the dev profile");
        }

        UUID orgId = jdbc.sql("INSERT INTO organization (name) VALUES ('Demo Organization') RETURNING id")
            .query(UUID.class).single();
        for (SeedUser u : USERS) {
            UUID userId = jdbc.sql("""
                    INSERT INTO app_user (organization_id, username, password_hash, clearance)
                    VALUES (:org, :username, :hash, CAST(:clearance AS classification)) RETURNING id
                    """)
                .param("org", orgId).param("username", u.username())
                .param("hash", encoder.encode(password)).param("clearance", u.clearance())
                .query(UUID.class).single();
            for (String role : u.roles()) {
                jdbc.sql("INSERT INTO user_role (organization_id, user_id, role) VALUES (:org, :user, CAST(:role AS app_role))")
                    .param("org", orgId).param("user", userId).param("role", role).update();
            }
            audit.bySystem(orgId, "USER_SEEDED", "app_user", userId,
                           Map.of("roles", Map.of("new", u.roles()), "clearance", Map.of("new", u.clearance())), "dev seed");
        }
        log.info("Seeded Demo Organization with users {}", USERS.stream().map(SeedUser::username).toList());
    }
}
