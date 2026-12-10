package io.conduit.security;

import org.springframework.stereotype.Component;

import java.time.Clock;
import java.util.concurrent.ConcurrentHashMap;

// Keyed by workflow id, never by the raw endpoint token, so the token is not kept in memory here.
// State is in memory: it resets on restart and is not shared between app instances.
@Component
public class WorkflowRateLimiter {

    private final RateLimitProperties properties;
    private final Clock clock;
    private final ConcurrentHashMap<Long, TokenBucket> buckets = new ConcurrentHashMap<>();

    public WorkflowRateLimiter(RateLimitProperties properties, Clock clock) {
        this.properties = properties;
        this.clock = clock;
    }

    public RateLimitDecision tryAcquire(Long workflowId) {
        long now = clock.millis();
        // computeIfAbsent guarantees two simultaneous first requests share one bucket.
        TokenBucket bucket = buckets.computeIfAbsent(workflowId,
                id -> new TokenBucket(properties.capacity(), properties.refillPerSecond(), now));
        return bucket.tryConsume(now);
    }
}
