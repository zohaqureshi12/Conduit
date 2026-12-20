package io.conduit.controller;

import io.conduit.dto.ApiError;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

// Last line of defence for exceptions no other handler took. Without it, Tomcat logs the full
// exception (message + stack trace), and messages can contain SQL values, URLs or payload data.
// Lowest order: the specific advices (ApiExceptionHandler, BodyTooLargeAdvice, order 0) are asked first.
//
// Two error formats, on purpose: /api/** is read by programs, so it gets the ApiError JSON;
// everything else (/hooks/**) gets fixed plain text, because webhook senders only read the status.
@RestControllerAdvice
@Order(Ordered.LOWEST_PRECEDENCE)
public class UnhandledExceptionAdvice {

    private static final Logger log = LoggerFactory.getLogger(UnhandledExceptionAdvice.class);

    @ExceptionHandler(Exception.class)
    public ResponseEntity<?> handle(Exception e, HttpServletRequest request) throws Exception {
        // Rethrown unchanged, so the framework keeps handling them exactly as before:
        // - ErrorResponse (e.g. 405, 415, missing parameter): Spring's own resolver answers with the right status.
        // - Spring Security exceptions: the security filter chain turns them into 401 / 403.
        if (e instanceof ErrorResponse || e instanceof AccessDeniedException || e instanceof AuthenticationException) {
            throw e;
        }
        // Class name only: never the exception object or its message.
        log.error("Unhandled exception: {}", e.getClass().getSimpleName());
        if (isApi(request)) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(ApiError.of("internal_error", "Internal error"));
        }
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .contentType(MediaType.TEXT_PLAIN)
                .body("Internal error");
    }

    // By path, not by controller class, so a new /api controller is covered automatically.
    // Same rule as ApiKeyAuthenticationFilter and SecurityConfig.
    private static boolean isApi(HttpServletRequest request) {
        return request.getRequestURI().substring(request.getContextPath().length()).startsWith("/api/");
    }
}
