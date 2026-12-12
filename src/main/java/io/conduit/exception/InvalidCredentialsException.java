package io.conduit.exception;

// Thrown for BOTH "no such email" and "wrong password", so callers cannot tell them apart.
public class InvalidCredentialsException extends RuntimeException {

    public InvalidCredentialsException() {
        super("Invalid email or password");
    }
}
