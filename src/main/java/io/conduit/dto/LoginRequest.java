package io.conduit.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

// No password rules here: login must never hint at what a valid password looks like.
public record LoginRequest(
        @NotBlank @Size(max = 255) String email,
        @NotBlank @Size(max = 255) String password
) {

    // A record's default toString() would print the password if this were ever logged.
    @Override
    public String toString() {
        return "LoginRequest[<hidden>]";
    }
}
