package io.conduit.security;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.conduit.exception.AuthRateLimitedException;
import io.conduit.metrics.ConduitMetrics;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.util.Locale;

// Rate limit for POST /api/auth/login, /register and /forgot-password: one token bucket per client IP
// (IPv6: per /64) and one per email. Both must allow the request. Every attempt counts, success or failure.
// /resend-verification and /change-password have one bucket per user id instead: their caller is logged in.
// Called by AuthController before any service, so a rejected request costs no database work and no BCrypt.
// State is in memory: it resets on restart and is not shared between app instances.
@Slf4j
@Component
public class AuthRateLimiter {

    // The email is chosen by the caller, so the email caches must be bounded. When full, Caffeine drops
    // the least useful entries. Flooding them with new emails is itself held back by the per-IP limit.
    private static final long MAX_IP_KEYS = 10_000;
    private static final long MAX_EMAIL_KEYS = 100_000;
    private static final long MAX_USER_KEYS = 100_000;

    private final Clock clock;
    private final ConduitMetrics metrics;
    private final Buckets loginPerIp;
    private final Buckets loginPerEmail;
    private final Buckets registerPerIp;
    private final Buckets registerPerEmail;
    private final Buckets resendPerUser;
    private final Buckets forgotPerIp;
    private final Buckets forgotPerEmail;
    private final Buckets changePasswordPerUser;

    public AuthRateLimiter(AuthRateLimitProperties properties, Clock clock, ConduitMetrics metrics) {
        this.clock = clock;
        this.metrics = metrics;
        this.loginPerIp = new Buckets(properties.loginPerIp(), MAX_IP_KEYS);
        this.loginPerEmail = new Buckets(properties.loginPerEmail(), MAX_EMAIL_KEYS);
        this.registerPerIp = new Buckets(properties.registerPerIp(), MAX_IP_KEYS);
        this.registerPerEmail = new Buckets(properties.registerPerEmail(), MAX_EMAIL_KEYS);
        this.resendPerUser = new Buckets(properties.resendPerUser(), MAX_USER_KEYS);
        this.forgotPerIp = new Buckets(properties.forgotPerIp(), MAX_IP_KEYS);
        this.forgotPerEmail = new Buckets(properties.forgotPerEmail(), MAX_EMAIL_KEYS);
        this.changePasswordPerUser = new Buckets(properties.changePasswordPerUser(), MAX_USER_KEYS);
    }

    // Throws AuthRateLimitedException when over the limit; returns normally otherwise.
    public void checkLogin(String remoteAddr, String email) {
        check("login", loginPerIp, loginPerEmail, remoteAddr, email);
    }

    public void checkRegister(String remoteAddr, String email) {
        check("register", registerPerIp, registerPerEmail, remoteAddr, email);
    }

    // Unknown emails count too, so a 429 says nothing about whether the account exists.
    public void checkForgotPassword(String remoteAddr, String email) {
        check("forgot-password", forgotPerIp, forgotPerEmail, remoteAddr, email);
    }

    public void checkResend(Long userId) {
        checkUser("resend", resendPerUser, userId);
    }

    public void checkChangePassword(Long userId) {
        checkUser("change-password", changePasswordPerUser, userId);
    }

    private void checkUser(String endpoint, Buckets buckets, Long userId) {
        RateLimitDecision byUser = buckets.tryConsume(userId.toString(), clock.millis());
        if (!byUser.allowed()) {
            reject(endpoint, "user", byUser);
        }
    }

    private void check(String endpoint, Buckets ipBuckets, Buckets emailBuckets, String remoteAddr, String email) {
        long now = clock.millis();

        // IP first. If it refuses, the email bucket is not touched.
        RateLimitDecision ip = ipBuckets.tryConsume(ClientIpKey.of(remoteAddr), now);
        if (!ip.allowed()) {
            reject(endpoint, "ip", ip);
        }

        // Missing or blank email: IP check only. (@Valid already rejects those before this runs.)
        String emailKey = normaliseEmail(email);
        if (emailKey != null) {
            RateLimitDecision byEmail = emailBuckets.tryConsume(emailKey, now);
            if (!byEmail.allowed()) {
                reject(endpoint, "email", byEmail);
            }
        }
    }

    // The only log line for a rejection. Never the email, the IP or the password; the request id
    // comes from the MDC through the log pattern.
    private void reject(String endpoint, String scope, RateLimitDecision decision) {
        log.warn("Auth request rate limited. endpoint={} scope={}", endpoint, scope);
        metrics.authRateLimitRejected();
        throw new AuthRateLimitedException(decision.retryAfterSeconds());
    }

    // Same canonical form AuthService stores, so "Bob@X.test " and "bob@x.test" share one bucket.
    static String normaliseEmail(String email) {
        if (email == null || email.isBlank()) {
            return null;
        }
        return email.trim().toLowerCase(Locale.ROOT);
    }

    // One bounded cache of buckets for one limit.
    private static final class Buckets {

        private final AuthRateLimitProperties.Limit limit;
        private final Cache<String, TokenBucket> cache;

        Buckets(AuthRateLimitProperties.Limit limit, long maxKeys) {
            this.limit = limit;
            this.cache = Caffeine.newBuilder()
                    .maximumSize(maxKeys)
                    // A bucket left alone for one full period has refilled completely, so dropping it
                    // then changes nothing. (Caffeine measures this with its own timer, not our Clock.)
                    .expireAfterAccess(limit.period())
                    .build();
        }

        RateLimitDecision tryConsume(String key, long now) {
            // Like computeIfAbsent in WorkflowRateLimiter: Caffeine creates at most one bucket per key,
            // so two simultaneous first requests share it. TokenBucket.tryConsume is synchronized.
            TokenBucket bucket = cache.get(key, k -> new TokenBucket(limit.capacity(), limit.refillPerSecond(), now));
            return bucket.tryConsume(now);
        }
    }
}
