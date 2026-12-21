package io.conduit.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

// Token-bucket settings for POST /api/auth/login, /register, /resend-verification, /forgot-password
// and /change-password
// (conduit.auth.rate-limit.*).
// No defaults on purpose: every limit must be written in application.yaml, and the app refuses
// to start if one is missing or not positive (checked here, like JwtProperties).
@ConfigurationProperties(prefix = "conduit.auth.rate-limit")
public record AuthRateLimitProperties(
        Limit loginPerIp,
        Limit loginPerEmail,
        Limit registerPerIp,
        Limit registerPerEmail,
        Limit resendPerUser,
        Limit forgotPerIp,
        Limit forgotPerEmail,
        Limit changePasswordPerUser
) {

    public AuthRateLimitProperties {
        requirePresent(loginPerIp, "login-per-ip");
        requirePresent(loginPerEmail, "login-per-email");
        requirePresent(registerPerIp, "register-per-ip");
        requirePresent(registerPerEmail, "register-per-email");
        requirePresent(resendPerUser, "resend-per-user");
        requirePresent(forgotPerIp, "forgot-per-ip");
        requirePresent(forgotPerEmail, "forgot-per-email");
        requirePresent(changePasswordPerUser, "change-password-per-user");
    }

    private static void requirePresent(Limit limit, String name) {
        if (limit == null) {
            throw new IllegalStateException("conduit.auth.rate-limit." + name + " must be set");
        }
    }

    // "capacity" requests at once, earned back evenly over "period" (e.g. 5 per 15m = one every 3 minutes).
    public record Limit(int capacity, Duration period) {

        public Limit {
            if (capacity <= 0) {
                throw new IllegalStateException("conduit.auth.rate-limit capacity must be positive");
            }
            if (period == null || !period.isPositive()) {
                throw new IllegalStateException("conduit.auth.rate-limit period must be positive");
            }
        }

        double refillPerSecond() {
            return capacity * 1000.0 / period.toMillis();
        }
    }
}
