package io.conduit.exception;

// Cloudflare says the Turnstile token is not valid (400). No message and no stack trace:
// it is an expected answer, and TurnstileVerifier has already written the one log line.
public class CaptchaFailedException extends RuntimeException {

    public CaptchaFailedException() {
        super(null, null, false, false);
    }
}
