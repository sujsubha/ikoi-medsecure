package com.medsecure.audit;

import com.medsecure.identity.MedSecureUser;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Audit queries for administrators (ADMIN role enforced in SecurityConfig). */
@RestController
@RequestMapping("/api/v1/audit-events")
public class AuditController {

    public record AuditEventView(UUID id, String actorType, UUID actorUserId, String action, String entityType,
                                 UUID entityId, Map<String, Object> changedFields, String reason,
                                 String correlationId, OffsetDateTime occurredAt) {}

    private final JdbcClient jdbc;
    private final tools.jackson.databind.ObjectMapper json;

    public AuditController(JdbcClient jdbc, tools.jackson.databind.ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    @GetMapping
    @SuppressWarnings("unchecked")
    public List<AuditEventView> list(@AuthenticationPrincipal MedSecureUser user,
                                     @RequestParam(required = false) String entityType,
                                     @RequestParam(required = false) UUID entityId,
                                     @RequestParam(defaultValue = "100") int limit) {
        int bounded = Math.max(1, Math.min(limit, 500));
        return jdbc.sql("""
                SELECT id, actor_type::text, actor_user_id, action, entity_type, entity_id, changed_fields::text,
                       reason, correlation_id, occurred_at
                  FROM audit_event
                 WHERE organization_id = :org
                   AND (CAST(:entityType AS text) IS NULL OR entity_type = :entityType)
                   AND (CAST(:entityId AS uuid) IS NULL OR entity_id = :entityId)
                 ORDER BY occurred_at DESC
                 LIMIT :limit
                """)
            .param("org", user.organizationId())
            .param("entityType", entityType)
            .param("entityId", entityId)
            .param("limit", bounded)
            .query((rs, i) -> new AuditEventView(
                    rs.getObject(1, UUID.class), rs.getString(2), rs.getObject(3, UUID.class), rs.getString(4),
                    rs.getString(5), rs.getObject(6, UUID.class), json.readValue(rs.getString(7), Map.class),
                    rs.getString(8), rs.getString(9), rs.getObject(10, OffsetDateTime.class)))
            .list();
    }
}
