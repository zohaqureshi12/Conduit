package io.conduit.security;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WorkflowRateLimiterTest {

    private static final Long WORKFLOW_1 = 1L;
    private static final Long WORKFLOW_2 = 2L;

    private final MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));

    private WorkflowRateLimiter limiter(int capacity, double refillPerSecond) {
        return new WorkflowRateLimiter(new RateLimitProperties(capacity, refillPerSecond), clock);
    }

    @Test
    void allowsUpToCapacity() {
        WorkflowRateLimiter limiter = limiter(3, 1);

        for (int i = 0; i < 3; i++) {
            assertTrue(limiter.tryAcquire(WORKFLOW_1).allowed(), "call " + (i + 1) + " should be allowed");
        }
    }

    @Test
    void rejectsWhenEmpty() {
        WorkflowRateLimiter limiter = limiter(3, 1);
        drain(limiter, WORKFLOW_1, 3);

        assertFalse(limiter.tryAcquire(WORKFLOW_1).allowed());
    }

    @Test
    void refillsAfterTimeAdvances() {
        WorkflowRateLimiter limiter = limiter(3, 1);
        drain(limiter, WORKFLOW_1, 3);

        clock.advance(Duration.ofSeconds(1));

        assertTrue(limiter.tryAcquire(WORKFLOW_1).allowed());
        assertFalse(limiter.tryAcquire(WORKFLOW_1).allowed());
    }

    @Test
    void doesNotRefillAboveCapacity() {
        WorkflowRateLimiter limiter = limiter(3, 1);
        drain(limiter, WORKFLOW_1, 3);

        clock.advance(Duration.ofHours(1));

        drain(limiter, WORKFLOW_1, 3);
        assertFalse(limiter.tryAcquire(WORKFLOW_1).allowed());
    }

    @Test
    void retryAfterIsOneSecondWhenJustEmptied() {
        WorkflowRateLimiter limiter = limiter(3, 1);
        drain(limiter, WORKFLOW_1, 3);

        RateLimitDecision decision = limiter.tryAcquire(WORKFLOW_1);

        assertFalse(decision.allowed());
        assertEquals(1, decision.retryAfterSeconds());
    }

    @Test
    void retryAfterRoundsUp() {
        // capacity 3, refill 0.5 tokens/s
        WorkflowRateLimiter limiter = limiter(3, 0.5);
        drain(limiter, WORKFLOW_1, 3);

        // tokens = 0, need 1 more: 1 / 0.5 = 2 s -> 2
        assertEquals(2, limiter.tryAcquire(WORKFLOW_1).retryAfterSeconds());

        // after 1.5 s: tokens = 1.5 * 0.5 = 0.75, need 0.25 more: 0.25 / 0.5 = 0.5 s -> ceil -> 1
        clock.advance(Duration.ofMillis(1500));
        RateLimitDecision decision = limiter.tryAcquire(WORKFLOW_1);
        assertFalse(decision.allowed());
        assertEquals(1, decision.retryAfterSeconds());
    }

    @Test
    void workflowsAreIndependent() {
        WorkflowRateLimiter limiter = limiter(3, 1);
        drain(limiter, WORKFLOW_1, 3);
        assertFalse(limiter.tryAcquire(WORKFLOW_1).allowed());

        drain(limiter, WORKFLOW_2, 3);
    }

    // Consumes `count` tokens and asserts that every one was allowed.
    private static void drain(WorkflowRateLimiter limiter, Long workflowId, int count) {
        for (int i = 0; i < count; i++) {
            assertTrue(limiter.tryAcquire(workflowId).allowed(),
                    "workflow " + workflowId + " call " + (i + 1) + " should be allowed");
        }
    }

    // A Clock the test moves forward by hand, so no Thread.sleep is needed.
    private static final class MutableClock extends Clock {
        private Instant now;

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
