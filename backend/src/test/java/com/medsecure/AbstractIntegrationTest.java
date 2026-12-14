package com.medsecure;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Integration tests run against PostgreSQL 18 (the M0 compatibility check) with the real roles:
 * the application connects as medsecure_app, the worker side as medsecure_worker.
 * Every test creates its own organizations, so two-organization isolation is always exercised.
 *
 * One container is shared by every test class (singleton pattern). Spring caches the application
 * context across classes, so a container per class would leave later classes pointing at a fresh,
 * unmigrated database. Testcontainers' Ryuk sidecar removes the container when the JVM exits.
 */
@SpringBootTest
@AutoConfigureMockMvc
public abstract class AbstractIntegrationTest {

    protected static final String SERVICE_TOKEN = "test-service-token-0123456789abcdef0123";
    protected static final String PASSWORD = "correct horse battery staple";

    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:18")
        .withInitScript("db/test-init.sql");

    static {
        POSTGRES.start();
    }

    static Path artifactRoot;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) throws Exception {
        artifactRoot = Files.createTempDirectory("medsecure-artifacts");
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", () -> "medsecure_app");
        registry.add("spring.datasource.password", () -> "app-test-password");
        registry.add("spring.flyway.user", POSTGRES::getUsername);
        registry.add("spring.flyway.password", POSTGRES::getPassword);
        registry.add("medsecure.artifact-root", () -> artifactRoot.toString());
        registry.add("medsecure.contracts-dir", () -> Path.of("..", "contracts").toAbsolutePath().normalize().toString());
        registry.add("medsecure.service-token", () -> SERVICE_TOKEN);
    }

    @Autowired
    protected MockMvc mvc;

    @Autowired
    protected ObjectMapper json;

    @Autowired
    protected PasswordEncoder encoder;

    protected String suffix;

    @BeforeEach
    void newSuffix() {
        suffix = UUID.randomUUID().toString().substring(0, 8);
    }

    protected static Connection ownerConnection() throws SQLException {
        return DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(), POSTGRES.getPassword());
    }

    protected static Connection workerConnection() throws SQLException {
        return DriverManager.getConnection(POSTGRES.getJdbcUrl(), "medsecure_worker", "worker-test-password");
    }

    /** Creates an organization and a user with the given role and clearance; returns the username. */
    protected String createUser(String orgName, String username, String role, String clearance) throws SQLException {
        try (Connection c = ownerConnection()) {
            var org = c.prepareStatement("""
                INSERT INTO organization (name) VALUES (?) ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id
                """);
            org.setString(1, orgName);
            var rs = org.executeQuery();
            rs.next();
            UUID orgId = rs.getObject(1, UUID.class);

            var user = c.prepareStatement("""
                INSERT INTO app_user (organization_id, username, password_hash, clearance)
                VALUES (?, ?, ?, CAST(? AS classification)) RETURNING id
                """);
            user.setObject(1, orgId);
            user.setString(2, username);
            user.setString(3, encoder.encode(PASSWORD));
            user.setString(4, clearance);
            var urs = user.executeQuery();
            urs.next();
            UUID userId = urs.getObject(1, UUID.class);

            var grant = c.prepareStatement("INSERT INTO user_role (organization_id, user_id, role) VALUES (?, ?, CAST(? AS app_role))");
            grant.setObject(1, orgId);
            grant.setObject(2, userId);
            grant.setString(3, role);
            grant.executeUpdate();
        }
        return username;
    }

    protected MockHttpSession login(String username) throws Exception {
        MvcResult result = mvc.perform(post("/api/v1/auth/login").with(csrf())
                .contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(java.util.Map.of("username", username, "password", PASSWORD))))
            .andExpect(status().isOk())
            .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    protected JsonNode upload(MockHttpSession session, String content, String classification, String idempotencyKey,
                              int expectedStatus) throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", "note.txt", "text/plain", content.getBytes());
        MvcResult result = mvc.perform(multipart("/api/v1/artifacts").file(file)
                .param("artifactType", "ATTACHMENT")
                .param("classification", classification)
                .header("Idempotency-Key", idempotencyKey)
                .session(session).with(csrf()))
            .andExpect(status().is(expectedStatus))
            .andReturn();
        return json.readTree(result.getResponse().getContentAsString());
    }
}
