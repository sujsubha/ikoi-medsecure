package com.medsecure.identity;

import com.medsecure.common.Classification;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/** Loads users, their active roles and their organization's separation-of-duties setting. */
@Service
public class UserDirectory implements UserDetailsService {

    private final JdbcClient jdbc;

    public UserDirectory(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public MedSecureUser loadUserByUsername(String username) {
        return jdbc.sql("""
                SELECT u.id, u.organization_id, u.username, u.password_hash, u.clearance::text,
                       u.active AND o.active AS active, o.separation_of_duties,
                       COALESCE(string_agg(r.role::text, ',') FILTER (WHERE r.revoked_at IS NULL), '') AS roles
                  FROM app_user u
                  JOIN organization o ON o.id = u.organization_id
                  LEFT JOIN user_role r ON r.user_id = u.id
                 WHERE u.username = :username
                 GROUP BY u.id, o.id
                """)
            .param("username", username.toLowerCase())
            .query((rs, i) -> new MedSecureUser(
                    rs.getObject("id", UUID.class),
                    rs.getObject("organization_id", UUID.class),
                    rs.getString("username"),
                    rs.getString("password_hash"),
                    Classification.valueOf(rs.getString("clearance")),
                    parseRoles(rs.getString("roles")),
                    rs.getBoolean("active"),
                    rs.getBoolean("separation_of_duties")))
            .optional()
            .orElseThrow(() -> new UsernameNotFoundException("unknown user"));
    }

    public void recordLogin(UUID userId) {
        jdbc.sql("UPDATE app_user SET last_login_at = now() WHERE id = :id").param("id", userId).update();
    }

    private static Set<MedSecureUser.Role> parseRoles(String csv) {
        if (csv == null || csv.isBlank()) {
            return EnumSet.noneOf(MedSecureUser.Role.class);
        }
        return Arrays.stream(csv.split(","))
            .map(MedSecureUser.Role::valueOf)
            .collect(Collectors.toCollection(() -> EnumSet.noneOf(MedSecureUser.Role.class)));
    }
}
