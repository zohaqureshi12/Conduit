package io.conduit.exception;

// Thrown when a login or register attempt is over its rate limit. Carries no message and no
// stack trace: it is an expected answer (429), not a bug, and it is never logged.
public class AuthRateLimitedException extends RuntimeException {

    private final long retryAfterSeconds;

    public AuthRateLimitedException(long retryAfterSeconds) {
        super(null, null, false, false);
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public long retryAfterSeconds() {
        return retryAfterSeconds;
    }
}
