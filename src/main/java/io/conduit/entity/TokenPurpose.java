package io.conduit.entity;

// What a user_tokens row may be used for. Must match the CHECK constraint in V3.
public enum TokenPurpose {
    VERIFY_EMAIL,
    RESET_PASSWORD // not used yet
}
