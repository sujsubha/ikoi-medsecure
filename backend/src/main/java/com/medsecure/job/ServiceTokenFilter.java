package com.medsecure.job;

import com.medsecure.common.Hashing;
import com.medsecure.common.MedSecureProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Authenticates the processing worker on /internal/** with the shared service token (ADR-011). */
@Component
public class ServiceTokenFilter extends OncePerRequestFilter {

    private final String expected;

    public ServiceTokenFilter(MedSecureProperties properties) {
        this.expected = "Bearer " + properties.serviceToken();
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().startsWith("/internal/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!Hashing.constantTimeEquals(expected, request.getHeader(HttpHeaders.AUTHORIZATION))) {
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        chain.doFilter(request, response);
    }
}
