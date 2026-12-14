package com.medsecure.common;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.nio.file.Path;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/** Typed configuration under the {@code medsecure} prefix. Startup fails if required values are missing. */
@Validated
@ConfigurationProperties(prefix = "medsecure")
public record MedSecureProperties(
        Path artifactRoot,
        Path contractsDir,
        @NotBlank @Size(min = 32, message = "service token must be at least 32 characters") String serviceToken,
        Jobs jobs,
        Seed seed) {

    public record Jobs(Duration sweepInterval, @Min(1024) long maxResultBytes) {}

    public record Seed(String password) {}
}
