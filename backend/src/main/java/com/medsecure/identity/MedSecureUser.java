package com.medsecure.identity;

import com.medsecure.common.Classification;
import java.io.Serial;
import java.io.Serializable;
import java.util.Collection;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * The authenticated principal. Authorization decisions read only these fields (ADR-011),
 * so a later switch to OIDC changes how the principal is built, not how it is checked.
 */
public record MedSecureUser(
        UUID id,
        UUID organizationId,
        String username,
        String passwordHash,
        Classification clearance,
        Set<Role> roles,
        boolean active,
        boolean separationOfDuties) implements UserDetails, Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    public enum Role { ANALYST, REVIEWER, ADMIN }

    public boolean has(Role role) {
        return roles.contains(role);
    }

    public boolean canRead(Classification recordClassification) {
        return clearance.covers(recordClassification);
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return roles.stream().map(r -> new SimpleGrantedAuthority("ROLE_" + r.name())).collect(Collectors.toSet());
    }

    @Override
    public String getPassword() {
        return passwordHash;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public boolean isEnabled() {
        return active;
    }

    /** Never expose the hash beyond authentication. */
    public MedSecureUser withoutPassword() {
        return new MedSecureUser(id, organizationId, username, "", clearance, roles, active, separationOfDuties);
    }
}
