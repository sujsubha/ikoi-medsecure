package com.medsecure.job;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import java.util.UUID;

/**
 * Result submitted by the worker (LLD 3.3).
 * {@code resultDocument} is the exact JSON text {"result", "recordErrors", "warnings"} and
 * {@code resultDigest} is SHA-256 of its UTF-8 bytes. Hashing the transmitted text, rather than
 * re-serialized JSON, keeps the digest identical across Python and Java.
 */
public record JobSubmission(
        @NotNull UUID jobId,
        @Min(1) int attempt,
        @NotNull UUID leaseToken,
        @Min(1) int contractVersion,
        @NotNull Outcome outcome,
        @Valid @NotNull Processor processor,
        @NotNull String resultDocument,
        @NotBlank @Pattern(regexp = "^[0-9a-f]{64}$") String resultDigest,
        @Valid Error error) {

    public enum Outcome { SUCCEEDED, PARTIAL, FAILED }

    public record Processor(@NotBlank String name, @NotBlank String version) {}

    public record Error(@NotBlank String code, String message, boolean retryable) {}
}
