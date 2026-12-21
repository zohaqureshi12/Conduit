package io.conduit.dto;

import java.nio.charset.StandardCharsets;

// The rules for a new password, shared by register, reset and change.
final class PasswordRules {

    static final int MIN_LENGTH = 8;
    static final int MAX_LENGTH = 72;

    private PasswordRules() {
    }

    // BCrypt only uses the first 72 BYTES. @Size counts characters, and a non-ASCII
    // character can take up to 4 bytes, so check the byte length too. (null is left to @NotBlank.)
    static boolean fitsBcrypt(String password) {
        return password == null || password.getBytes(StandardCharsets.UTF_8).length <= MAX_LENGTH;
    }
}
