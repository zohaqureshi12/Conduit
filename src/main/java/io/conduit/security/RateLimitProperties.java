package io.conduit.security;

import jakarta.validation.constraints.Positive;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

// Global token-bucket settings for webhook ingest (conduit.rate-limit.*).
@Validated
@ConfigurationProperties(prefix = "conduit.rate-limit")
public record RateLimitProperties(
        @DefaultValue("60") @Positive int capacity,
        @DefaultValue("1") @Positive double refillPerSecond
) {
}
