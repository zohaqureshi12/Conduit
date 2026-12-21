package io.conduit.mail;

// Published inside the transaction that sets a new password (reset or change).
public record PasswordChanged(Long userId, String email) {

    // A record's default toString() would print the email if this were ever logged.
    @Override
    public String toString() {
        return "PasswordChanged[userId=" + userId + ", email=<hidden>]";
    }
}
