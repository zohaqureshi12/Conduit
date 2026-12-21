package io.conduit.mail;

import io.conduit.config.AppProperties;
import io.conduit.logging.RequestIdFilter;
import io.conduit.metrics.ConduitMetrics;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.apache.logging.log4j.core.config.Configurator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.MDC;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;

import java.net.URISyntaxException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

// The real email executor. Builds its own small Spring context (no database), because contexts created by
// Spring's test framework get a synchronous executor. The sender blocks on a latch, so nothing sleeps.
@ExtendWith(OutputCaptureExtension.class)
class EmailExecutorTest {

    private static final String EMAIL = "leak-executor@example.test";
    private static final int CAPACITY = EmailExecutorConfig.THREADS + EmailExecutorConfig.QUEUE_CAPACITY;

    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final CountDownLatch sendStarted = new CountDownLatch(1);
    private final CountDownLatch mailServerAnswers = new CountDownLatch(1);
    private final List<String> sentBy = new CopyOnWriteArrayList<>(); // "<thread name> <request id>"
    private final AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
    private VerificationEmailListener listener;

    @BeforeEach
    void startContext() throws URISyntaxException {
        // No Spring Boot here, so load our real Log4j2 config (same reason as SmtpEmailSenderTest).
        Configurator.reconfigure(EmailExecutorTest.class.getResource("/log4j2-spring.xml").toURI());

        EmailSender slowSender = (to, subject, body) -> {
            sendStarted.countDown();
            try {
                mailServerAnswers.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            sentBy.add(Thread.currentThread().getName() + " " + MDC.get(RequestIdFilter.MDC_KEY));
        };
        context.registerBean(MeterRegistry.class, () -> registry);
        context.registerBean(AppProperties.class, () -> new AppProperties("http://localhost:3000"));
        context.registerBean(EmailSender.class, () -> slowSender);
        context.register(ConduitMetrics.class, EmailExecutorConfig.class, VerificationEmailListener.class);
        context.refresh();
        listener = context.getBean(VerificationEmailListener.class);
    }

    @AfterEach
    void stopContext() {
        mailServerAnswers.countDown();
        context.close();
        MDC.clear();
    }

    private void requestEmail() {
        listener.sendVerificationEmail(new VerificationEmailRequested(7L, EMAIL, "leak-raw-token"));
    }

    private double failures() {
        return registry.get(ConduitMetrics.EMAIL_SENT).tag(ConduitMetrics.TAG_RESULT, "FAILURE").counter().count();
    }

    @Test
    void callerDoesNotWaitForASlowMailServerAndTheRequestIdIsKept() throws Exception {
        MDC.put(RequestIdFilter.MDC_KEY, "request-1");

        requestEmail(); // would hang here if it ran on this thread: the mail server has not answered

        assertThat(sendStarted.await(5, TimeUnit.SECONDS)).isTrue();
        assertThat(sentBy).isEmpty();

        mailServerAnswers.countDown();
        context.close(); // waits for running and queued emails
        assertThat(sentBy).singleElement().asString().startsWith("email-").endsWith(" request-1");
    }

    @Test
    void fullQueueDropsTheEmailWithoutAnExceptionAndCountsIt(CapturedOutput output) {
        for (int i = 0; i < CAPACITY; i++) {
            requestEmail();
        }
        assertThat(failures()).isZero();

        assertThatCode(this::requestEmail).doesNotThrowAnyException();

        assertThat(failures()).isEqualTo(1.0);
        assertThat(output.getAll())
                .containsOnlyOnce("Email dropped reason=QUEUE_FULL")
                .doesNotContain(EMAIL)
                .doesNotContain("leak-raw-token");

        mailServerAnswers.countDown();
        context.close();
        assertThat(sentBy).hasSize(CAPACITY); // everything that was accepted is still sent
    }
}
