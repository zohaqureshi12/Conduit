package io.conduit.mail;

// Published inside the forgot-password transaction; PasswordEmailListener acts on it after the commit.
// The only place that carries the raw token: the database has just its hash.
public record PasswordResetRequested(Long userId, String email, String rawToken) {

    // A record's default toString() would print the email and the token if this were ever logged.
    @Override
    public String toString() {
        return "PasswordResetRequested[userId=" + userId + ", email=<hidden>, rawToken=<hidden>]";
    }
}
