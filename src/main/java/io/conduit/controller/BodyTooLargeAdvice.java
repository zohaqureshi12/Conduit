package io.conduit.controller;

import io.conduit.security.BodyTooLargeException;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

// Order 0: asked before UnhandledExceptionAdvice (lowest order), so these specific handlers win.
// Webhooks only: on /api the same exception belongs to ApiExceptionHandler. Both have order 0, so
// if their controllers overlapped, nothing would guarantee which one answers.
@Order(0)
@RestControllerAdvice(assignableTypes = WebhookController.class)
public class BodyTooLargeAdvice {

    // Spring wraps IOExceptions from @RequestBody, so our exception arrives as the "cause".
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<String> handle(HttpMessageNotReadableException e) {
        if (e.getCause() instanceof BodyTooLargeException) {
            return ResponseEntity.status(HttpStatus.PAYLOAD_TOO_LARGE)
                    .contentType(MediaType.TEXT_PLAIN)
                    .body("Body too large");
        }
        return ResponseEntity.badRequest()
                .contentType(MediaType.TEXT_PLAIN)
                .body("Unreadable request body");
    }
}