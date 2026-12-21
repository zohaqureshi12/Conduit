package io.conduit.exception;

// The current password given to change-password is wrong (400, not 401: the caller's login is fine).
// No message and no stack trace: it is an expected answer.
public class WrongPasswordException extends RuntimeException {

    public WrongPasswordException() {
        super(null, null, false, false);
    }
}
