package io.conduit.mail;

import io.conduit.exception.EmailSendException;
import io.conduit.metrics.ConduitMetrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.mail.MessagingException;
import jakarta.mail.SendFailedException;
import org.apache.logging.log4j.core.config.Configurator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mail.MailAuthenticationException;
import org.springframework.mail.MailParseException;
import org.springframework.mail.MailSendException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;

import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.URISyntaxException;
import java.net.URL;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

// Unit test: no Spring context, no SMTP server. JavaMailSender is a Mockito mock.
@ExtendWith(OutputCaptureExtension.class)
class SmtpEmailSenderTest {

    private static final String FROM = "no-reply@conduit.test";

    // Unique markers: if one appears in the output, it leaked.
    private final String to = "leakrecipient-" + UUID.randomUUID() + "@example.test";
    private final String subject = "LEAKSUBJECT " + UUID.randomUUID();
    private final String body = "Click https://conduit.test/verify?token=LEAKBODY" + UUID.randomUUID();

    private final JavaMailSender mailSender = mock(JavaMailSender.class);
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final SmtpEmailSender sender =
            new SmtpEmailSender(mailSender, new EmailProperties(FROM), new ConduitMetrics(registry));

    // No Spring context here, so load our real Log4j2 config (same reason as LogEncodingTest).
    @BeforeAll
    static void loadRealLoggingConfig() throws URISyntaxException {
        URL config = SmtpEmailSenderTest.class.getResource("/log4j2-spring.xml");
        assertThat(config).isNotNull();
        Configurator.reconfigure(config.toURI());
    }

    private double count(String result) {
        return registry.get(ConduitMetrics.EMAIL_SENT).tag(ConduitMetrics.TAG_RESULT, result).counter().count();
    }

    private void assertNothingSecretLogged(CapturedOutput output) {
        assertThat(output.getAll())
                .contains("Email send result=")
                .doesNotContain(to)
                .doesNotContain(subject)
                .doesNotContain("LEAKBODY");
    }

    // ---- sending ---------------------------------------------------------------------------------

    @Test
    void successSendsTheExactMessage(CapturedOutput output) {
        sender.send(to, subject, body);

        ArgumentCaptor<SimpleMailMessage> captor = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(captor.capture());
        SimpleMailMessage message = captor.getValue();
        assertThat(message.getFrom()).isEqualTo(FROM);
        assertThat(message.getTo()).containsExactly(to);
        assertThat(message.getSubject()).isEqualTo(subject);
        assertThat(message.getText()).isEqualTo(body);

        assertThat(output.getAll()).contains("Email send result=sent");
        assertThat(count("SUCCESS")).isEqualTo(1.0);
        assertThat(count("FAILURE")).isZero();
        assertNothingSecretLogged(output);
    }

    @Test
    void mailExceptionBecomesEmailSendExceptionWithNothingCopied(CapturedOutput output) {
        // Spring's real messages look like this: they name the recipient.
        doThrow(new MailSendException("Failed messages: Invalid Addresses " + to))
                .when(mailSender).send(any(SimpleMailMessage.class));

        Throwable thrown = catchThrowable(() -> sender.send(to, subject, body));

        assertThat(thrown).isInstanceOf(EmailSendException.class);
        assertThat(thrown.getMessage()).isNull();
        assertThat(thrown.getCause()).isNull();
        assertThat(output.getAll()).contains("Email send result=failed reason=SEND_FAILED");
        assertThat(count("FAILURE")).isEqualTo(1.0);
        assertThat(count("SUCCESS")).isZero();
        assertNothingSecretLogged(output);
    }

    // ---- failure categories ----------------------------------------------------------------------

    @Test
    void failureReasonsComeFromTypesNotMessages() {
        assertThat(SmtpEmailSender.failureReason(new MailAuthenticationException("535 bad login")))
                .isEqualTo("AUTH_FAILED");
        assertThat(SmtpEmailSender.failureReason(new MailSendException("Mail server connection failed",
                new MessagingException("Couldn't connect", new SocketTimeoutException("connect timed out")))))
                .isEqualTo("TIMEOUT");
        assertThat(SmtpEmailSender.failureReason(new MailSendException("Mail server connection failed",
                new MessagingException("Couldn't connect", new ConnectException("Connection refused")))))
                .isEqualTo("CONNECTION_FAILED");
        assertThat(SmtpEmailSender.failureReason(new MailParseException("Illegal address")))
                .isEqualTo("INVALID_ADDRESS");
        // A per-message failure is not the cause: it sits in getMessageExceptions().
        assertThat(SmtpEmailSender.failureReason(
                new MailSendException(Map.of(new Object(), new SendFailedException("550 rejected")))))
                .isEqualTo("INVALID_ADDRESS");
        assertThat(SmtpEmailSender.failureReason(new MailSendException("something else")))
                .isEqualTo("SEND_FAILED");
    }

    // ---- header injection guard ------------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {"victim@example.test\r\nBcc: everyone@example.test", "victim@example.test\nBcc: x@y.test"})
    void lineBreakInRecipientIsRefusedBeforeSending(String badTo) {
        assertThatThrownBy(() -> sender.send(badTo, subject, body))
                .isInstanceOf(IllegalArgumentException.class)
                .message().doesNotContain("victim");
        verifyNoInteractions(mailSender);
    }

    @Test
    void lineBreakInSubjectIsRefusedBeforeSending() {
        assertThatThrownBy(() -> sender.send(to, "Hello\r\nBcc: everyone@example.test", body))
                .isInstanceOf(IllegalArgumentException.class)
                .message().doesNotContain("Bcc");
        verifyNoInteractions(mailSender);
    }

    @Test
    void missingFieldsAreRefused() {
        assertThatThrownBy(() -> sender.send(null, subject, body)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> sender.send(" ", subject, body)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> sender.send(to, "", body)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> sender.send(to, subject, null)).isInstanceOf(IllegalArgumentException.class);
        verifyNoInteractions(mailSender);
    }

    @Test
    void lineBreaksInTheBodyAreFine() {
        assertThatCode(() -> sender.send(to, subject, "line one\r\nline two\n")).doesNotThrowAnyException();
    }

    // ---- from address ----------------------------------------------------------------------------

    @Test
    void fromAddressIsValidatedAtStartup() {
        assertThatThrownBy(() -> new EmailProperties(" ")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new EmailProperties("not an address")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new EmailProperties("a@example.test, b@example.test"))
                .isInstanceOf(IllegalStateException.class);
        assertThatCode(() -> new EmailProperties("no-reply@conduit.local")).doesNotThrowAnyException();
    }
}
