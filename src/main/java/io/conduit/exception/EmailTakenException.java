package io.conduit.exception;

public class EmailTakenException extends RuntimeException {

    public EmailTakenException() {
        // No email in the message, so it can never leak into a log.
        super("Email already registered");
    }
}
