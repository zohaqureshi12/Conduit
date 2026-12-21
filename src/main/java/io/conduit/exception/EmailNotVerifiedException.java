package io.conduit.exception;

// The caller must verify their email address before doing this (403).
// No message and no stack trace: it is an expected answer.
public class EmailNotVerifiedException extends RuntimeException {

    public EmailNotVerifiedException() {
        super(null, null, false, false);
    }
}
