package io.conduit.exception;

public class UnsafeTargetUrlException extends RuntimeException {

    public UnsafeTargetUrlException() {
        // Never include the URL: it could end up in a log or an error body.
        super("Target URL is not allowed");
    }
}
