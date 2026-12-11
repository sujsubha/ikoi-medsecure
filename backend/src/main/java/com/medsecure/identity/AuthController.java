package com.medsecure.identity;

import com.medsecure.audit.AuditService;
import com.medsecure.common.ApiException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class AuthController {

    public record LoginRequest(@NotBlank @Size(max = 64) String username, @NotBlank @Size(max = 256) String password) {}

    public record MeResponse(UUID id, UUID organizationId, String username, String clearance,
                             Set<MedSecureUser.Role> roles, boolean separationOfDuties) {
        static MeResponse of(MedSecureUser u) {
            return new MeResponse(u.id(), u.organizationId(), u.username(), u.clearance().name(), u.roles(),
                                  u.separationOfDuties());
        }
    }

    private final AuthenticationManager authenticationManager;
    private final SecurityContextRepository securityContextRepository;
    private final UserDirectory users;
    private final AuditService audit;

    public AuthController(AuthenticationManager authenticationManager, SecurityContextRepository securityContextRepository,
                          UserDirectory users, AuditService audit) {
        this.authenticationManager = authenticationManager;
        this.securityContextRepository = securityContextRepository;
        this.users = users;
        this.audit = audit;
    }

    /** Touching the token makes Spring Security issue the XSRF-TOKEN cookie before the first POST. */
    @GetMapping("/auth/csrf")
    public Map<String, String> csrf(CsrfToken token) {
        return Map.of("headerName", token.getHeaderName());
    }

    /** Not transactional on purpose: a failed-login audit event must survive the error response. */
    @PostMapping("/auth/login")
    public MeResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest,
                            HttpServletResponse httpResponse) {
        Authentication authenticated;
        try {
            authenticated = authenticationManager.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(request.username().toLowerCase(), request.password()));
        } catch (AuthenticationException e) {
            audit.bySystem(null, "LOGIN_FAILED", "app_user", null,
                           Map.of("username", Map.of("new", request.username().toLowerCase())), null);
            throw new ApiException(HttpStatus.UNAUTHORIZED, "LOGIN_FAILED", "Invalid username or password");
        }

        MedSecureUser user = ((MedSecureUser) authenticated.getPrincipal()).withoutPassword();
        Authentication session = UsernamePasswordAuthenticationToken.authenticated(user, null, user.getAuthorities());

        // New session ID on login (session fixation protection), then store the context in the session.
        httpRequest.getSession(true);
        httpRequest.changeSessionId();
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(session);
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, httpRequest, httpResponse);

        users.recordLogin(user.id());
        audit.byUser(user, "LOGIN", "app_user", user.id(), Map.of(), null);
        return MeResponse.of(user);
    }

    @GetMapping("/me")
    public MeResponse me(@AuthenticationPrincipal MedSecureUser user) {
        return MeResponse.of(user);
    }
}
