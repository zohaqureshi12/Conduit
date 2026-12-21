package io.conduit.exception;

// A token from an emailed link is unknown, already used or expired (400). Deliberately does not say which.
// Not the same as InvalidTokenException, which is about JWTs (401).
// No message and no stack trace: it is an expected answer.
public class InvalidEmailTokenException extends RuntimeException {

    public InvalidEmailTokenException() {
        super(null, null, false, false);
    }
}
