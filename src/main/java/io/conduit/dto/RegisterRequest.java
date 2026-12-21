package io.conduit.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record RegisterRequest(
        @NotBlank @Email @Size(max = 255) String email,
        @NotBlank @Size(min = PasswordRules.MIN_LENGTH, max = PasswordRules.MAX_LENGTH) String password,
        // Token from the Cloudflare Turnstile widget. Cloudflare documents 2048 characters as the maximum.
        @NotBlank @Size(max = 2048) String turnstileToken
) {

    @AssertTrue(message = "password must be at most 72 bytes")
    public boolean isPasswordWithinBcryptLimit() {
        return PasswordRules.fitsBcrypt(password);
    }

    // A record's default toString() would print the password if this were ever logged.
    @Override
    public String toString() {
        return "RegisterRequest[<hidden>]";
    }
}
