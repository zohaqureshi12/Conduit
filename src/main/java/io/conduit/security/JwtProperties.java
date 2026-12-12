package io.conduit.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.nio.charset.StandardCharsets;
import java.time.Duration;

// JWT settings (conduit.jwt.*). The secret comes from the CONDUIT_JWT_SECRET env var.
@ConfigurationProperties(prefix = "conduit.jwt")
public record JwtProperties(String secret, Duration ttl) {

    // HS256 needs a key of at least 256 bits; a shorter one is easy to brute-force.
    public static final int MIN_SECRET_BYTES = 32;

    public JwtProperties {
        // Messages never include the secret itself.
        if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < MIN_SECRET_BYTES) {
            throw new IllegalStateException(
                    "conduit.jwt.secret (env CONDUIT_JWT_SECRET) must be at least " + MIN_SECRET_BYTES + " bytes");
        }
        if (ttl == null || ttl.isZero() || ttl.isNegative()) {
            throw new IllegalStateException("conduit.jwt.ttl must be a positive duration");
        }
    }
}
