package io.conduit.controller;

import io.conduit.dto.ApiKeyResponse;
import io.conduit.dto.ChangePasswordRequest;
import io.conduit.dto.ForgotPasswordRequest;
import io.conduit.dto.LoginRequest;
import io.conduit.dto.RegisterRequest;
import io.conduit.dto.RegisterResponse;
import io.conduit.dto.ResetPasswordRequest;
import io.conduit.dto.TokenResponse;
import io.conduit.dto.UserResponse;
import io.conduit.dto.VerifyEmailRequest;
import io.conduit.security.AuthRateLimiter;
import io.conduit.security.CurrentUser;
import io.conduit.security.TurnstileVerifier;
import io.conduit.service.AuthService;
import io.conduit.service.EmailVerificationService;
import io.conduit.service.PasswordService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final EmailVerificationService emailVerificationService;
    private final PasswordService passwordService;
    private final AuthRateLimiter authRateLimiter;
    private final TurnstileVerifier turnstileVerifier;

    // The rate-limit check comes first, before AuthService opens a transaction, touches the database or
    // runs BCrypt. getRemoteAddr() is the TCP peer: forwarding headers are never read
    // (server.forward-headers-strategy: none).
    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public RegisterResponse register(@Valid @RequestBody RegisterRequest request, HttpServletRequest http) {
        authRateLimiter.checkRegister(http.getRemoteAddr(), request.email());
        // After the rate limit on purpose: a request it blocks never reaches Cloudflare.
        turnstileVerifier.verify(request.turnstileToken(), http.getRemoteAddr());
        return authService.register(request);
    }

    @PostMapping("/login")
    public TokenResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest http) {
        authRateLimiter.checkLogin(http.getRemoteAddr(), request.email());
        return authService.login(request);
    }

    // Public: the token from the email is the proof. POST, not GET, so a mail scanner that opens links
    // cannot use the token up.
    @PostMapping("/verify-email")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void verifyEmail(@Valid @RequestBody VerifyEmailRequest request) {
        emailVerificationService.verify(request.token());
    }

    // Needs a login (JWT or API key). Always 204, also when already verified or when the mail server is down.
    @PostMapping("/resend-verification")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void resendVerification(Authentication authentication) {
        Long userId = CurrentUser.id(authentication);
        authRateLimiter.checkResend(userId);
        emailVerificationService.resend(userId);
    }

    // Public. Always 204, whether or not the email has an account. Same order of checks as register.
    @PostMapping("/forgot-password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void forgotPassword(@Valid @RequestBody ForgotPasswordRequest request, HttpServletRequest http) {
        authRateLimiter.checkForgotPassword(http.getRemoteAddr(), request.email());
        turnstileVerifier.verify(request.turnstileToken(), http.getRemoteAddr());
        passwordService.forgot(request.email());
    }

    // Public: the token from the email is the proof.
    @PostMapping("/reset-password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        passwordService.reset(request);
    }

    // Needs a login and the current password. Also logs out the JWT that was used for this call.
    @PostMapping("/change-password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void changePassword(Authentication authentication, @Valid @RequestBody ChangePasswordRequest request) {
        Long userId = CurrentUser.id(authentication);
        authRateLimiter.checkChangePassword(userId);
        passwordService.change(userId, request);
    }

    // Spring Security has already validated the token before this runs.
    @GetMapping("/me")
    public UserResponse me(Authentication authentication) {
        return authService.me(CurrentUser.id(authentication));
    }

    // JWT only (SecurityConfig): an API-key caller gets 403 before reaching these.
    @PostMapping("/api-key")
    public ApiKeyResponse createApiKey(Authentication authentication) {
        return authService.createApiKey(CurrentUser.id(authentication));
    }

    @DeleteMapping("/api-key")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revokeApiKey(Authentication authentication) {
        authService.revokeApiKey(CurrentUser.id(authentication));
    }
}
