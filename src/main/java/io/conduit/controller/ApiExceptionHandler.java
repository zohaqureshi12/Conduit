package io.conduit.controller;

import io.conduit.dto.ApiError;
import io.conduit.exception.AuthRateLimitedException;
import io.conduit.exception.CaptchaFailedException;
import io.conduit.exception.CaptchaUnavailableException;
import io.conduit.exception.EmailNotVerifiedException;
import io.conduit.exception.EmailTakenException;
import io.conduit.exception.InvalidCredentialsException;
import io.conduit.exception.InvalidEmailTokenException;
import io.conduit.exception.InvalidTokenException;
import io.conduit.exception.UnsafeTargetUrlException;
import io.conduit.exception.WorkflowLimitException;
import io.conduit.exception.WorkflowNotFoundException;
import io.conduit.exception.WrongPasswordException;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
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
        return json(HttpStatus.BAD_REQUEST)
                .body(ApiError.of("invalid_parameter", "Invalid value for '" + e.getName() + "'"));
    }

    @ExceptionHandler(WorkflowNotFoundException.class)
    public ResponseEntity<ApiError> workflowNotFound(WorkflowNotFoundException e) {
        return json(HttpStatus.NOT_FOUND)
                .body(ApiError.of("workflow_not_found", "Workflow not found"));
    }

    @ExceptionHandler(EmailNotVerifiedException.class)
    public ResponseEntity<ApiError> emailNotVerified(EmailNotVerifiedException e) {
        return json(HttpStatus.FORBIDDEN)
                .body(ApiError.of("email_not_verified", "Verify your email address before creating workflows"));
    }

    @ExceptionHandler(WorkflowLimitException.class)
    public ResponseEntity<ApiError> workflowLimit(WorkflowLimitException e) {
        return json(HttpStatus.CONFLICT)
                .body(ApiError.of("workflow_limit_reached", "Workflow limit reached"));
    }

    @ExceptionHandler(UnsafeTargetUrlException.class)
    public ResponseEntity<ApiError> unsafeTargetUrl(UnsafeTargetUrlException e) {
        // Deliberately vague: no URL, and no hint of which SSRF rule matched.
        return json(HttpStatus.BAD_REQUEST)
                .body(ApiError.of("unsafe_target_url", "Target URL is not allowed"));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ApiError> validation(MethodArgumentNotValidException e) {
        Map<String, String> fields = new LinkedHashMap<>();
        // Only field names and rule messages; never the rejected values (they may be passwords).
        for (FieldError error : e.getBindingResult().getFieldErrors()) {
            fields.putIfAbsent(error.getField(), error.getDefaultMessage());
        }
        return json(HttpStatus.BAD_REQUEST)
                .body(new ApiError("validation_failed", "Request body is invalid", fields));
    }

    // Malformed JSON, a missing body, or a value of the wrong type.
    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<ApiError> unreadableBody(HttpMessageNotReadableException e) {
        // Fixed text: Jackson's message quotes pieces of the body (it may hold a password).
        return json(HttpStatus.BAD_REQUEST)
                .body(ApiError.of("malformed_request", "Unreadable request body"));
    }

    @ExceptionHandler(EmailTakenException.class)
    public ResponseEntity<ApiError> emailTaken(EmailTakenException e) {
        return json(HttpStatus.CONFLICT)
                .body(ApiError.of("email_taken", "Email already registered"));
    }

    @ExceptionHandler(InvalidCredentialsException.class)
    public ResponseEntity<ApiError> invalidCredentials(InvalidCredentialsException e) {
        return json(HttpStatus.UNAUTHORIZED)
                .body(ApiError.of("invalid_credentials", "Invalid email or password"));
    }

    // No log line here and nothing from the exception in the body: AuthRateLimiter already wrote the one
    // log line for this rejection. One message for both the IP and the email limit.
    @ExceptionHandler(AuthRateLimitedException.class)
    public ResponseEntity<ApiError> authRateLimited(AuthRateLimitedException e) {
        return json(HttpStatus.TOO_MANY_REQUESTS)
                .header(HttpHeaders.RETRY_AFTER, String.valueOf(e.retryAfterSeconds()))
                .body(ApiError.of("rate_limited", "Too many attempts, try again later"));
    }

    // Turnstile: no log line here either (TurnstileVerifier logged the result), and one fixed message each.
    @ExceptionHandler(CaptchaFailedException.class)
    public ResponseEntity<ApiError> captchaFailed(CaptchaFailedException e) {
        return json(HttpStatus.BAD_REQUEST)
                .body(ApiError.of("captcha_failed", "Bot check failed, please try again"));
    }

    @ExceptionHandler(CaptchaUnavailableException.class)
    public ResponseEntity<ApiError> captchaUnavailable(CaptchaUnavailableException e) {
        return json(HttpStatus.SERVICE_UNAVAILABLE)
                .body(ApiError.of("captcha_unavailable", "Bot check is temporarily unavailable, try again later"));
    }

    // One answer for unknown, used and expired links. Not "invalid_token": that code means a bad JWT (401).
    @ExceptionHandler(InvalidEmailTokenException.class)
    public ResponseEntity<ApiError> invalidLink(InvalidEmailTokenException e) {
        return json(HttpStatus.BAD_REQUEST)
                .body(ApiError.of("invalid_link", "Link is invalid or has expired"));
    }

    @ExceptionHandler(WrongPasswordException.class)
    public ResponseEntity<ApiError> wrongPassword(WrongPasswordException e) {
        return json(HttpStatus.BAD_REQUEST)
                .body(ApiError.of("wrong_password", "Current password is incorrect"));
    }

    @ExceptionHandler(InvalidTokenException.class)
    public ResponseEntity<ApiError> invalidToken(InvalidTokenException e) {
        // Same header Spring Security sends for a bad token, so clients handle both the same way.
        return json(HttpStatus.UNAUTHORIZED)
                .header(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")
                .body(ApiError.of("invalid_token", "Token is no longer valid"));
    }

    // An explicit Content-Type makes Spring skip the caller's Accept header. Without it, a caller
    // sending "Accept: text/plain" could not be given JSON, and the exception escaped to Tomcat.
    private static ResponseEntity.BodyBuilder json(HttpStatus status) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON);
    }
}
