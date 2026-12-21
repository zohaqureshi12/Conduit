package io.conduit.support;

import io.conduit.mail.EmailExecutorConfig;
import io.conduit.mail.EmailSender;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.core.task.SyncTaskExecutor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

// Proves the spring.factories wiring: a plain @SpringBootTest, with no extra annotation, gets the fake
// as its EmailSender, and the fake is reset between test methods. Same configuration as
// ConduitApplicationTests, so both share one Spring context. Needs the Docker Postgres (port 5433).
@SpringBootTest
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class FakeEmailSenderWiringIntegrationTest {

    private static final String TO = "wiring-test@example.test";

    @Autowired
    private EmailSender emailSender;
    @Autowired
    private FakeEmailSender fakeEmailSender;
    @Autowired
    private ApplicationContext context;

    @Test
    @Order(1)
    void injectedEmailSenderIsTheFake() {
        assertThat(emailSender).isSameAs(fakeEmailSender);
    }

    // If this fails, tests would check the fake before a background thread has sent the email.
    @Test
    @Order(1)
    void emailsAreSentSynchronouslyInTests() {
        assertThat(context.getBean(EmailExecutorConfig.EMAIL_EXECUTOR)).isInstanceOf(SyncTaskExecutor.class);
    }

    @Test
    @Order(2)
    void fakeRecordsWhatIsSent() {
        emailSender.send(TO, "Subject", "Body");

        assertThat(fakeEmailSender.sentTo(TO))
                .containsExactly(new FakeEmailSender.SentEmail(TO, "Subject", "Body"));

        fakeEmailSender.failSends(true); // must not survive into the next test
    }

    @Test
    @Order(3)
    void nextTestStartsEmptyAndNotFailing() {
        assertThat(fakeEmailSender.sent()).isEmpty();
        assertThatCode(() -> emailSender.send(TO, "Subject", "Body")).doesNotThrowAnyException();
    }
}
