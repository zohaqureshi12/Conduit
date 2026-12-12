package io.conduit.controller;

import io.conduit.dto.ApiError;
import io.conduit.exception.EmailTakenException;
import io.conduit.exception.InvalidCredentialsException;
import io.conduit.exception.InvalidTokenException;
import io.conduit.exception.UnsafeTargetUrlException;
import io.conduit.exception.WorkflowLimitException;
import io.conduit.exception.WorkflowNotFoundException;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

import java.util.LinkedHashMap;
import java.util.Map;

// JSON errors for the /api controllers only, so webhook responses stay exactly as they were.
// Order 0: asked before UnhandledExceptionAdvice (lowest order), so these specific handlers win.
@Order(0)
@RestControllerAdvice(assignableTypes = {AuthController.class, WorkflowController.class})
public class ApiExceptionHandler {

    // e.g. GET /api/workflows/abc: the id is not a number. 400 instead of Spring's default error page.
    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    public ResponseEntity<ApiError> typeMismatch(MethodArgumentTypeMismatchException e) {
        // Name of the parameter only; the rejected value is not echoed.
        return ResponseEntity.badRequest()
                .body(ApiError.of("invalid_parameter", "Invalid value for '" + e.getName() + "'"));
    }

    @ExceptionHandler(WorkflowNotFoundException.class)
    public ResponseEntity<ApiError> workflowNotFound(WorkflowNotFoundException e) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(ApiError.of("workflow_not_found", "Workflow not found"));
    }

    @ExceptionHandler(WorkflowLimitException.class)
    public ResponseEntity<ApiError> workflowLimit(WorkflowLimitException e) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(ApiError.of("workflow_limit_reached", "Workflow limit reached"));
    }

    @ExceptionHandler(UnsafeTargetUrlException.class)
    public ResponseEntity<ApiError> unsafeTargetUrl(UnsafeTargetUrlException e) {
        // Deliberately vague: no URL, and no hint of which SSRF rule matched.
        return ResponseEntity.badRequest()
                .body(ApiError.of("unsafe_target_url", "Target URL is not allowed"));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiError> validation(MethodArgumentNotValidException e) {
        Map<String, String> fields = new LinkedHashMap<>();
        // Only field names and rule messages; never the rejected values (they may be passwords).
        for (FieldError error : e.getBindingResult().getFieldErrors()) {
            fields.putIfAbsent(error.getField(), error.getDefaultMessage());
        }
        return ResponseEntity.badRequest()
                .body(new ApiError("validation_failed", "Request body is invalid", fields));
    }

    @ExceptionHandler(EmailTakenException.class)
    public ResponseEntity<ApiError> emailTaken(EmailTakenException e) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(ApiError.of("email_taken", "Email already registered"));
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<ApiError> invalidCredentials(InvalidCredentialsException e) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(ApiError.of("invalid_credentials", "Invalid email or password"));
    }

    @ExceptionHandler(InvalidTokenException.class)
    public ResponseEntity<ApiError> invalidToken(InvalidTokenException e) {
        // Same header Spring Security sends for a bad token, so clients handle both the same way.
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")
                .body(ApiError.of("invalid_token", "Token is no longer valid"));
    }
}
