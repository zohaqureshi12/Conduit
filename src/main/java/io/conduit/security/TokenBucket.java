package io.conduit.security;

// One bucket per workflow. Starts full; earns tokens back continuously at refillPerSecond.
class TokenBucket {

    private final int capacity;
    private final double refillPerSecond;
    private double tokens;
    private long lastRefillMillis;

    TokenBucket(int capacity, double refillPerSecond, long nowMillis) {
        this.capacity = capacity;
        this.refillPerSecond = refillPerSecond;
        this.tokens = capacity;
        this.lastRefillMillis = nowMillis;
    }

    // synchronized so that "refill, then take one" is a single step when two requests
    // for the same workflow arrive at once. Other workflows' buckets are not blocked.
    synchronized RateLimitDecision tryConsume(long nowMillis) {
        refill(nowMillis);
        if (tokens >= 1) {
            tokens -= 1;
            return RateLimitDecision.allow();
        }
        double secondsUntilOneToken = (1 - tokens) / refillPerSecond;
        // Round up so a client that waits Retry-After seconds is never rejected again for timing.
        long retryAfter = Math.max(1, (long) Math.ceil(secondsUntilOneToken));
        return RateLimitDecision.reject(retryAfter);
    }

    private void refill(long nowMillis) {
        // Ignore a clock that moves backwards instead of removing tokens.
        long elapsedMillis = Math.max(0, nowMillis - lastRefillMillis);
        tokens = Math.min(capacity, tokens + elapsedMillis * refillPerSecond / 1000.0);
        lastRefillMillis = nowMillis;
    }
}
