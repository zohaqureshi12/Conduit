package io.conduit.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record VerifyEmailRequest(@NotBlank @Size(max = 100) String token) {

    // A record's default toString() would print the token if this were ever logged.
    @Override
    public String toString() {
        return "VerifyEmailRequest[token=<hidden>]";
    }
}
