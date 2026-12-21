package io.conduit.dto;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ChangePasswordRequest(
        // Same limits as LoginRequest: only the new password has to follow the rules.
        @NotBlank @Size(max = 255) String currentPassword,
        @NotBlank @Size(min = PasswordRules.MIN_LENGTH, max = PasswordRules.MAX_LENGTH) String newPassword
) {

    @AssertTrue(message = "password must be at most 72 bytes")
    public boolean isNewPasswordWithinBcryptLimit() {
        return PasswordRules.fitsBcrypt(newPassword);
    }

    // A record's default toString() would print both passwords if this were ever logged.
    @Override
    public String toString() {
        return "ChangePasswordRequest[<hidden>]";
    }
}
