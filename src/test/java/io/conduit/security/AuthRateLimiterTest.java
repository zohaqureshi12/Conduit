package io.conduit.security;

import io.conduit.exception.AuthRateLimitedException;
import io.conduit.metrics.ConduitMetrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

// Plain unit test: no Spring. Time is moved by hand, so nothing sleeps.
class AuthRateLimiterTest {

    private static final String IP = "203.0.113.10";
    private static final String OTHER_IP = "203.0.113.20";
    private static final String EMAIL = "alice@example.test";

    private final MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();

    // login: 6 per minute per IP, 3 per 15 minutes per email. register: 4 per hour per IP, 2 per hour per email.
    // resend: 3 per hour per user. forgot: 4 per hour per IP, 2 per hour per email.
    // change password: 2 per hour per user.
    private final AuthRateLimiter limiter = new AuthRateLimiter(new AuthRateLimitProperties(
            limit(6, Duration.ofMinutes(1)),
            limit(3, Duration.ofMinutes(15)),
            limit(4, Duration.ofHours(1)),
            limit(2, Duration.ofHours(1)),
            limit(3, Duration.ofHours(1)),
            limit(4, Duration.ofHours(1)),
            limit(2, Duration.ofHours(1)),
            limit(2, Duration.ofHours(1))
    ), clock, new ConduitMetrics(registry));

    private static AuthRateLimitProperties.Limit limit(int capacity, Duration period) {
        return new AuthRateLimitProperties.Limit(capacity, period);
    }

    private void allowedLogin(String ip, String email) {
        assertThatCode(() -> limiter.checkLogin(ip, email)).doesNotThrowAnyException();
    }

    private long rejectedLogin(String ip, String email) {
        Throwable thrown = catchThrowable(() -> limiter.checkLogin(ip, email));
        assertThat(thrown).as("expected a rejection").isInstanceOf(AuthRateLimitedException.class);
        return ((AuthRateLimitedException) thrown).retryAfterSeconds();
    }

    private double authRejections() {
        return registry.get(ConduitMetrics.RATE_LIMIT_REJECTIONS)
                .tag(ConduitMetrics.TAG_SOURCE, ConduitMetrics.SOURCE_AUTH).counter().count();
    }

    @Test
    void emailLimitIsReachedAndRetryAfterIsWholeSecondsRoundedUp() {
        for (int i = 0; i < 3; i++) {
            allowedLogin(IP, EMAIL);
        }

        // 3 per 15 minutes = one token every 300 s.
        assertThat(rejectedLogin(IP, EMAIL)).isEqualTo(300);
    }

    @Test
    void ipLimitIsReachedAcrossDifferentEmails() {
        for (int i = 0; i < 6; i++) {
            allowedLogin(IP, "user" + i + "@example.test");
        }

        assertThat(rejectedLogin(IP, "someone-new@example.test")).isEqualTo(10); // 6 per minute = one every 10 s
    }

    @Test
    void tokensComeBackAfterTimePasses() {
        for (int i = 0; i < 3; i++) {
            allowedLogin(IP, EMAIL);
        }
        rejectedLogin(IP, EMAIL);

        clock.advance(Duration.ofSeconds(299));
        rejectedLogin(IP, EMAIL);

        clock.advance(Duration.ofSeconds(1));
        allowedLogin(IP, EMAIL);
        rejectedLogin(IP, EMAIL);
    }

    @Test
    void emailIsTrimmedAndLowercased() {
        allowedLogin(IP, "Alice@Example.TEST");
        allowedLogin(IP, "  alice@example.test  ");
        allowedLogin(IP, "ALICE@EXAMPLE.TEST");

        rejectedLogin(IP, EMAIL);
    }

    @Test
    void ipAndEmailAreCountedSeparately() {
        for (int i = 0; i < 3; i++) {
            allowedLogin(IP, EMAIL);
        }
        rejectedLogin(IP, EMAIL);

        // Same IP, other email: the IP still has tokens left.
        allowedLogin(IP, "bob@example.test");
        // Other IP, same email: the email bucket is still empty.
        rejectedLogin(OTHER_IP, EMAIL);
    }

    @Test
    void missingOrBlankEmailIsLimitedByIpOnly() {
        for (int i = 0; i < 3; i++) {
            allowedLogin(IP, null);
            allowedLogin(IP, "   ");
        }

        rejectedLogin(IP, null);
    }

    @Test
    void ipv6AddressesInOneSlash64ShareTheIpBucket() {
        for (int i = 0; i < 6; i++) {
            allowedLogin("2001:db8:1:2::" + (i + 1), "user" + i + "@example.test");
        }

        rejectedLogin("2001:db8:1:2:ffff:ffff:ffff:ffff", "someone-new@example.test");
        allowedLogin("2001:db8:1:3::1", "someone-new@example.test");
    }

    @Test
    void loginAndRegisterHaveSeparateBuckets() {
        for (int i = 0; i < 3; i++) {
            allowedLogin(IP, EMAIL);
        }
        rejectedLogin(IP, EMAIL);

        assertThatCode(() -> limiter.checkRegister(IP, EMAIL)).doesNotThrowAnyException();
        assertThatCode(() -> limiter.checkRegister(IP, EMAIL)).doesNotThrowAnyException();
        assertThatThrownBy(() -> limiter.checkRegister(IP, EMAIL)).isInstanceOf(AuthRateLimitedException.class);
    }

    @Test
    void resendIsLimitedPerUserAndRefillsEvenly() {
        for (int i = 0; i < 3; i++) {
            assertThatCode(() -> limiter.checkResend(1L)).doesNotThrowAnyException();
        }

        Throwable thrown = catchThrowable(() -> limiter.checkResend(1L));
        assertThat(thrown).isInstanceOf(AuthRateLimitedException.class);
        // 3 per hour = one token every 20 minutes.
        assertThat(((AuthRateLimitedException) thrown).retryAfterSeconds()).isEqualTo(1200);
        assertThat(authRejections()).isEqualTo(1.0);
        assertThatCode(() -> limiter.checkResend(2L)).doesNotThrowAnyException();

        clock.advance(Duration.ofMinutes(20));
        assertThatCode(() -> limiter.checkResend(1L)).doesNotThrowAnyException();
    }

    @Test
    void forgotPasswordAndChangePasswordHaveTheirOwnBuckets() {
        for (int i = 0; i < 2; i++) {
            assertThatCode(() -> limiter.checkForgotPassword(IP, EMAIL)).doesNotThrowAnyException();
            assertThatCode(() -> limiter.checkChangePassword(1L)).doesNotThrowAnyException();
        }

        assertThatThrownBy(() -> limiter.checkForgotPassword(OTHER_IP, EMAIL))
                .isInstanceOf(AuthRateLimitedException.class);
        assertThatThrownBy(() -> limiter.checkChangePassword(1L)).isInstanceOf(AuthRateLimitedException.class);

        // Nothing else is used up: login, register, resend and other users still work.
        allowedLogin(IP, EMAIL);
        assertThatCode(() -> limiter.checkRegister(IP, EMAIL)).doesNotThrowAnyException();
        assertThatCode(() -> limiter.checkResend(1L)).doesNotThrowAnyException();
        assertThatCode(() -> limiter.checkChangePassword(2L)).doesNotThrowAnyException();
    }

    @Test
    void everyRejectionCountsInTheAuthMetricOnly() {
        for (int i = 0; i < 3; i++) {
            allowedLogin(IP, EMAIL);
        }

        rejectedLogin(IP, EMAIL);
        rejectedLogin(IP, EMAIL);

        assertThat(authRejections()).isEqualTo(2.0);
        assertThat(registry.get(ConduitMetrics.RATE_LIMIT_REJECTIONS)
                .tag(ConduitMetrics.TAG_SOURCE, ConduitMetrics.SOURCE_WEBHOOK).counter().count()).isZero();
    }

    @Test
    void parallelRequestsForOneEmailGetExactlyCapacityThrough() throws Exception {
        int threads = 32;
        int requests = 200;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> results = new ArrayList<>();
        try {
            for (int i = 0; i < requests; i++) {
                // A different IP for each request, so only the one email bucket is shared.
                String ip = "198.51." + (i / 250) + "." + (i % 250);
                results.add(pool.submit(() -> {
                    start.await();
                    try {
                        limiter.checkLogin(ip, EMAIL);
                        return true;
                    } catch (AuthRateLimitedException e) {
                        return false;
                    }
                }));
            }
            start.countDown(); // release every thread at once

            int allowed = 0;
            for (Future<Boolean> result : results) {
                if (result.get(10, TimeUnit.SECONDS)) {
                    allowed++;
                }
            }
            assertThat(allowed).isEqualTo(3);
            assertThat(authRejections()).isEqualTo(requests - 3);
        } finally {
            pool.shutdownNow();
        }
    }

    // A Clock the test moves forward by hand (same idea as in WorkflowRateLimiterTest).
    private static final class MutableClock extends Clock {
        private volatile Instant now;

        MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }
}
