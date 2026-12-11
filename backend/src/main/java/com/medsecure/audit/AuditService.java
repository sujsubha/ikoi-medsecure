package com.medsecure.audit;

import com.medsecure.common.CorrelationIdFilter;
import com.medsecure.identity.MedSecureUser;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

/**
 * Writes audit events (ADR-012): actor, action, entity, changed fields, reason, correlation ID, time.
 * Callers invoke it inside the same transaction as the change it records.
 */
@Service
public class AuditService {

    public enum ActorType { USER, SYSTEM, AI }

    private final JdbcClient jdbc;
    private final ObjectMapper json;

    public AuditService(JdbcClient jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    /** A change made by a signed-in user. {@code changedFields} maps field name to {old, new}. */
    public void byUser(MedSecureUser user, String action, String entityType, UUID entityId,
                       Map<String, ?> changedFields, String reason) {
        insert(user.organizationId(), ActorType.USER, user.id(), action, entityType, entityId, changedFields, reason);
    }

    public void bySystem(UUID organizationId, String action, String entityType, UUID entityId,
                         Map<String, ?> changedFields, String reason) {
        insert(organizationId, ActorType.SYSTEM, null, action, entityType, entityId, changedFields, reason);
    }

    /** A read of RESTRICTED material (ADR-012). */
    public void restrictedRead(MedSecureUser user, String entityType, UUID entityId) {
        insert(user.organizationId(), ActorType.USER, user.id(), "READ_RESTRICTED", entityType, entityId, Map.of(), null);
    }

    public static Map<String, Map<String, Object>> change(String field, Object oldValue, Object newValue) {
        java.util.HashMap<String, Object> values = new java.util.HashMap<>();
        values.put("old", oldValue);
        values.put("new", newValue);
        return Map.of(field, values);
    }

    private void insert(UUID organizationId, ActorType actorType, UUID actorUserId, String action,
                        String entityType, UUID entityId, Map<String, ?> changedFields, String reason) {
        jdbc.sql("""
                INSERT INTO audit_event (organization_id, actor_type, actor_user_id, action, entity_type, entity_id,
                                         changed_fields, reason, correlation_id)
                VALUES (:org, CAST(:actorType AS actor_type), :actor, :action, :entityType, :entityId,
                        CAST(:changed AS jsonb), :reason, :correlationId)
                """)
            .param("org", organizationId)
            .param("actorType", actorType.name())
            .param("actor", actorUserId)
            .param("action", action)
            .param("entityType", entityType)
            .param("entityId", entityId)
            .param("changed", json.writeValueAsString(changedFields == null ? Map.of() : changedFields))
            .param("reason", reason)
            .param("correlationId", CorrelationIdFilter.current())
            .update();
    }
}
