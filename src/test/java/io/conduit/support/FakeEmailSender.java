package io.conduit.support;

import io.conduit.exception.EmailSendException;
import io.conduit.mail.EmailSender;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

// In-memory EmailSender for tests. Every Spring test context gets one automatically, as the primary
// EmailSender (FakeEmailSenderContextCustomizerFactory), and it is reset before every test method
// (FakeEmailSenderResetListener). Both are registered in src/test/resources/META-INF/spring.factories.
// Thread-safe: real-server tests send from Tomcat's threads. Contexts are shared between test classes,
// so assert with sentTo(<your own unique address>) rather than counting everything.
public class FakeEmailSender implements EmailSender {

    public record SentEmail(String to, String subject, String body) {
    }

    private final List<SentEmail> sent = new CopyOnWriteArrayList<>();
    private volatile boolean failing;

    @Override
    public void send(String to, String subject, String body) {
        if (failing) {
            throw new EmailSendException();
        }
        sent.add(new SentEmail(to, subject, body));
    }

    public List<SentEmail> sent() {
        return List.copyOf(sent);
    }

    public List<SentEmail> sentTo(String to) {
        return sent.stream().filter(email -> email.to().equalsIgnoreCase(to)).toList();
    }

    // true: every send throws EmailSendException, like the real sender when SMTP is down.
    public void failSends(boolean fail) {
        this.failing = fail;
    }

    public void reset() {
        sent.clear();
        failing = false;
    }
}
