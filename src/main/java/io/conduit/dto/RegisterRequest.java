package io.conduit.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.nio.charset.StandardCharsets;

public record RegisterRequest(
        @NotBlank @Email @Size(max = 255) String email,
        @NotBlank @Size(min = 8, max = 72) String password,
        // Token from the Cloudflare Turnstile widget. Cloudflare documents 2048 characters as the maximum.
        @NotBlank @Size(max = 2048) String turnstileToken
) {

    // BCrypt only uses the first 72 BYTES. @Size counts characters, and a non-ASCII
    // character can take up to 4 bytes, so check the byte length too.
    @AssertTrue(message = "password must be at most 72 bytes")
    public boolean isPasswordWithinBcryptLimit() {
        return password == null || password.getBytes(StandardCharsets.UTF_8).length <= 72;
    }
}
