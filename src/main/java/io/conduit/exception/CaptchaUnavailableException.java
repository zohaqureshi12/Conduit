package io.conduit.exception;

// The Turnstile check could not be completed (timeout, connection error, bad answer, or a Cloudflare
// error the user cannot fix). Registration fails closed with 503. No message and no stack trace:
// TurnstileVerifier has already logged the reason.
public class CaptchaUnavailableException extends RuntimeException {

    public CaptchaUnavailableException() {
        super(null, null, false, false);
    }
}
