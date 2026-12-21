package io.conduit.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ForgotPasswordRequest(
        @NotBlank @Email @Size(max = 255) String email,
        @NotBlank @Size(max = 2048) String turnstileToken
) {

    // A record's default toString() would print the email and token if this were ever logged.
    @Override
    public String toString() {
        return "ForgotPasswordRequest[<hidden>]";
    }
}
