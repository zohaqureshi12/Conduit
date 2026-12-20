package io.conduit.mail;

// Sends one plain-text email. Throws EmailSendException if it could not be handed to the mail server.
// In tests every Spring context gets an in-memory fake instead (see io.conduit.support.FakeEmailSender).
public interface EmailSender {

    void send(String to, String subject, String body);
}
