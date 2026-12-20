package io.conduit.mail;

import io.conduit.exception.EmailSendException;
import io.conduit.metrics.ConduitMetrics;
import jakarta.mail.SendFailedException;
import jakarta.mail.internet.AddressException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.mail.MailAuthenticationException;
import org.springframework.mail.MailException;
import org.springframework.mail.MailParseException;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

// Sends plain-text email over SMTP with the JavaMailSender that Spring Boot configures from spring.mail.*.
// Writes exactly one log line per send. Never logs the recipient, the subject or the body
// (bodies will contain secret links, e.g. email verification).
@Slf4j
@Component
public class SmtpEmailSender implements EmailSender {

    private static final int MAX_CAUSE_DEPTH = 16;

    private final JavaMailSender mailSender;
    private final EmailProperties properties;
    private final ConduitMetrics metrics;

    public SmtpEmailSender(JavaMailSender mailSender, EmailProperties properties, ConduitMetrics metrics) {
        this.mailSender = mailSender;
        this.properties = properties;
        this.metrics = metrics;
    }

    @Override
    public void send(String to, String subject, String body) {
        // A line break in a header field could add extra headers (e.g. Bcc): header injection.
        requireSingleLine(to, "to");
        requireSingleLine(subject, "subject");
        if (body == null) {
            throw new IllegalArgumentException("body is required");
        }

        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(properties.from());
        message.setTo(to);
        message.setSubject(subject);
        message.setText(body);

        try {
            mailSender.send(message);
        } catch (MailException e) {
            // Only a fixed category: the exception's message can contain the recipient's address.
            log.warn("Email send result=failed reason={}", failureReason(e));
            metrics.emailFailed();
            throw new EmailSendException();
        }
        log.info("Email send result=sent");
        metrics.emailSent();
    }

    // The value itself never goes into the message.
    private static void requireSingleLine(String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " is required");
        }
        if (value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0) {
            throw new IllegalArgumentException(name + " must not contain line breaks");
        }
    }

    // AUTH_FAILED, TIMEOUT, CONNECTION_FAILED, INVALID_ADDRESS or SEND_FAILED, from types only.
    static String failureReason(MailException e) {
        if (e instanceof MailAuthenticationException) {
            return "AUTH_FAILED";
        }
        if (e instanceof MailParseException) {
            return "INVALID_ADDRESS";
        }
        // A connection failure is the exception's cause; a per-message failure sits in getMessageExceptions().
        List<Throwable> roots = new ArrayList<>();
        roots.add(e);
        if (e instanceof MailSendException sendException) {
            roots.addAll(List.of(sendException.getMessageExceptions()));
        }
        for (Throwable root : roots) {
            Throwable t = root;
            for (int depth = 0; t != null && depth < MAX_CAUSE_DEPTH; depth++, t = t.getCause()) {
                if (t instanceof SocketTimeoutException) {
                    return "TIMEOUT";
                }
                if (t instanceof ConnectException || t instanceof UnknownHostException) {
                    return "CONNECTION_FAILED";
                }
                if (t instanceof AddressException || t instanceof SendFailedException) {
                    return "INVALID_ADDRESS";
                }
            }
        }
        return "SEND_FAILED";
    }
}
