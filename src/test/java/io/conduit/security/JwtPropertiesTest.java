package io.conduit.security;

import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtPropertiesTest {

    private static final Duration HOUR = Duration.ofHours(1);

    @Test
    void secretShorterThan32BytesIsRejected() {
        String secret = "a".repeat(31);

        assertThatThrownBy(() -> new JwtProperties(secret, HOUR))
                .isInstanceOf(IllegalStateException.class)
                // The error must not echo the secret back.
                .message().doesNotContain(secret);
    }

    @Test
    void missingSecretIsRejected() {
        assertThatThrownBy(() -> new JwtProperties(null, HOUR)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new JwtProperties("", HOUR)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void secretOf32BytesIsAccepted() {
        assertThat(new JwtProperties("a".repeat(32), HOUR).secret()).hasSize(32);
    }

    @Test
    void nonPositiveTtlIsRejected() {
        String secret = "a".repeat(32);

        assertThatThrownBy(() -> new JwtProperties(secret, Duration.ZERO)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new JwtProperties(secret, null)).isInstanceOf(IllegalStateException.class);
    }
}
