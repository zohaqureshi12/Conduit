package io.conduit.security;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

import java.net.URI;

// Cloudflare Turnstile settings (conduit.turnstile.*).
// secret-key has no default on purpose: the app must not start without TURNSTILE_SECRET_KEY.
@ConfigurationProperties(prefix = "conduit.turnstile")
public record TurnstileProperties(
        String secretKey,
        @DefaultValue("https://challenges.cloudflare.com/turnstile/v0/siteverify") URI verifyUrl
) {

    public TurnstileProperties {
        // The message names the setting, never its value.
        if (secretKey == null || secretKey.isBlank()) {
            throw new IllegalStateException(
                    "conduit.turnstile.secret-key is missing: set the TURNSTILE_SECRET_KEY environment variable");
        }
        if (verifyUrl == null) {
            throw new IllegalStateException("conduit.turnstile.verify-url must be set");
        }
    }

    // A record's default toString() would print the secret if this object were ever logged.
    @Override
    public String toString() {
        return "TurnstileProperties[secretKey=<hidden>, verifyUrl=" + verifyUrl + "]";
    }
}
