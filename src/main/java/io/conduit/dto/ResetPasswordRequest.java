package io.conduit.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ResetPasswordRequest(
        @NotBlank @Size(max = 100) String token,
        @NotBlank @Size(min = PasswordRules.MIN_LENGTH, max = PasswordRules.MAX_LENGTH) String newPassword
) {

    @AssertTrue(message = "password must be at most 72 bytes")
    public boolean isNewPasswordWithinBcryptLimit() {
        return PasswordRules.fitsBcrypt(newPassword);
    }

    // A record's default toString() would print the token and password if this were ever logged.
    @Override
    public String toString() {
        return "ResetPasswordRequest[<hidden>]";
    }
}
