package io.conduit.exception;

// The token itself was valid, but it no longer identifies a usable caller (e.g. the user was deleted).
public class InvalidTokenException extends RuntimeException {

    public InvalidTokenException() {
        super("Token does not identify an existing user");
    }
}
