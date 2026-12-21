package io.conduit.mail;

import io.conduit.config.AppProperties;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

// Sends the verification email once the new user is really committed. A rolled-back register sends nothing.
// Runs on the request thread, so a slow mail server delays the register response.
@Slf4j
@Component
@RequiredArgsConstructor
public class VerificationEmailListener {

    static final String SUBJECT = "Verify your email address";

    private final EmailSender emailSender;
    private final AppProperties appProperties;

    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void sendVerificationEmail(VerificationEmailRequested event) {
        try {
            emailSender.send(event.email(), SUBJECT, body(event.rawToken()));
        } catch (RuntimeException e) {
            // Every RuntimeException, not just EmailSendException: Spring would log anything that escapes
            // together with the exception object. The user exists already, so register still answers 201.
            log.warn("Verification email not sent userId={}", event.userId());
        }
    }

    // The token is Base64URL, so it needs no escaping in a query string.
    private String body(String rawToken) {
        return """
                Welcome to Conduit!

                Open this link to verify your email address:

                %s/verify-email?token=%s

                The link expires in 24 hours.

                If you didn't sign up, ignore this email.
                """.formatted(appProperties.baseUrl(), rawToken);
    }
}
