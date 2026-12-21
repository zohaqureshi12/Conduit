package io.conduit.mail;

import io.conduit.config.AppProperties;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

// Sends the two password emails after the change is committed, on the email threads.
// Catches every RuntimeException for the same reason as VerificationEmailListener.
@Slf4j
@Component
@RequiredArgsConstructor
public class PasswordEmailListener {

    static final String RESET_SUBJECT = "Reset your password";
    static final String CHANGED_SUBJECT = "Your password was changed";

    private final EmailSender emailSender;
    private final AppProperties appProperties;

    @Async(EmailExecutorConfig.EMAIL_EXECUTOR)
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void sendResetEmail(PasswordResetRequested event) {
        // The token is Base64URL, so it needs no escaping in a query string.
        String body = """
                Someone asked to reset the password of your Conduit account.

                Open this link to choose a new password:

                %s/reset-password?token=%s

                The link expires in 1 hour.

                If you didn't ask for this, ignore this email.
                """.formatted(appProperties.baseUrl(), event.rawToken());
        try {
            emailSender.send(event.email(), RESET_SUBJECT, body);
        } catch (RuntimeException e) {
            log.warn("Password reset email not sent userId={}", event.userId());
        }
    }

    // No link on purpose: people should not learn to click links in security warnings.
    @Async(EmailExecutorConfig.EMAIL_EXECUTOR)
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void sendChangedEmail(PasswordChanged event) {
        String body = """
                The password of your Conduit account was just changed, and all devices were logged out.

                If this wasn't you, reset your password and review your API keys.
                """;
        try {
            emailSender.send(event.email(), CHANGED_SUBJECT, body);
        } catch (RuntimeException e) {
            log.warn("Password changed email not sent userId={}", event.userId());
        }
    }
}
