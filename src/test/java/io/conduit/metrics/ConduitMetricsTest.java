package io.conduit.metrics;

import io.conduit.service.DeliveryErrorClassifier;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.Tag;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

// Plain unit test: an in-memory registry, no Spring.
class ConduitMetricsTest {

    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final ConduitMetrics metrics = new ConduitMetrics(registry);

    @Test
    void rateLimitCountersExistAtZeroBeforeAnyRejection() {
        for (String source : new String[]{"WEBHOOK", "AUTH"}) {
            Counter counter = registry.get("conduit.ratelimit.rejections").tag("source", source).counter();

            assertThat(counter.count()).as(source).isZero();
            assertThat(counter.getId().getTags()).as(source).containsExactly(Tag.of("source", source));
        }
    }

    @Test
    void rateLimitRejectedIncrementsOnlyTheWebhookCounter() {
        metrics.rateLimitRejected();
        metrics.rateLimitRejected();

        assertThat(registry.get("conduit.ratelimit.rejections").tag("source", "WEBHOOK").counter().count())
                .isEqualTo(2.0);
        assertThat(registry.get("conduit.ratelimit.rejections").tag("source", "AUTH").counter().count()).isZero();
    }

    @Test
    void authRateLimitRejectedIncrementsOnlyTheAuthCounter() {
        metrics.authRateLimitRejected();

        assertThat(registry.get("conduit.ratelimit.rejections").tag("source", "AUTH").counter().count())
                .isEqualTo(1.0);
        assertThat(registry.get("conduit.ratelimit.rejections").tag("source", "WEBHOOK").counter().count()).isZero();
    }

    @Test
    void captchaCountersExistAtZeroAndCountSeparately() {
        metrics.captchaPassed();
        metrics.captchaFailed();
        metrics.captchaFailed();

        assertThat(registry.get("conduit.captcha.verifications").tag("result", "PASS").counter().count()).isEqualTo(1.0);
        assertThat(registry.get("conduit.captcha.verifications").tag("result", "FAIL").counter().count()).isEqualTo(2.0);
        assertThat(registry.get("conduit.captcha.verifications").tag("result", "ERROR").counter().count()).isZero();
    }

    @Test
    void emailCountersExistAtZeroAndCountSeparately() {
        assertThat(registry.get("conduit.email.sent").tag("result", "SUCCESS").counter().count()).isZero();

        metrics.emailSent();
        metrics.emailFailed();
        metrics.emailFailed();

        assertThat(registry.get("conduit.email.sent").tag("result", "SUCCESS").counter().count()).isEqualTo(1.0);
        assertThat(registry.get("conduit.email.sent").tag("result", "FAILURE").counter().count()).isEqualTo(2.0);
    }

    @Test
    void executionLogSaveFailureCounterExistsAtZeroWithoutTags() {
        Counter counter = registry.get("conduit.executionlog.save.failures").counter();

        assertThat(counter.count()).isZero();
        assertThat(counter.getId().getTags()).isEmpty();
    }

    @Test
    void executionLogSaveFailedIncrementsTheCounter() {
        metrics.executionLogSaveFailed();
        metrics.executionLogSaveFailed();

        assertThat(registry.get("conduit.executionlog.save.failures").counter().count()).isEqualTo(2.0);
    }

    @Test
    void recordDeliveryRecordsTheTimerWithOutcomeAndTargetType() {
        metrics.recordDelivery("DELIVERED", "SLACK", Duration.ofMillis(120));
        metrics.recordDelivery("DELIVERED", "SLACK", Duration.ofMillis(80));
        metrics.recordDelivery("DLQ_FAILED", "DISCORD", Duration.ofMillis(5000));

        Timer slack = registry.get("conduit.delivery.latency")
                .tag("outcome", "DELIVERED").tag("target_type", "SLACK").timer();
        assertThat(slack.count()).isEqualTo(2);
        assertThat(slack.totalTime(TimeUnit.MILLISECONDS)).isEqualTo(200.0);

        Timer discord = registry.get("conduit.delivery.latency")
                .tag("outcome", "DLQ_FAILED").tag("target_type", "DISCORD").timer();
        assertThat(discord.count()).isEqualTo(1);
        assertThat(discord.totalTime(TimeUnit.MILLISECONDS)).isEqualTo(5000.0);
    }

    @Test
    void deliveryFailedCountsByCategoryAndTargetType() {
        metrics.deliveryFailed("SSRF_BLOCKED", "GENERIC");
        metrics.deliveryFailed("SSRF_BLOCKED", "GENERIC");
        metrics.deliveryFailed("TIMEOUT", "DISCORD");

        assertThat(registry.get("conduit.delivery.failures")
                .tag("category", "SSRF_BLOCKED").tag("target_type", "GENERIC").counter().count()).isEqualTo(2.0);
        assertThat(registry.get("conduit.delivery.failures")
                .tag("category", "TIMEOUT").tag("target_type", "DISCORD").counter().count()).isEqualTo(1.0);
    }

    @Test
    void everyClassifierCategoryIsAcceptedAsIs() {
        for (String category : DeliveryErrorClassifier.CATEGORIES) {
            metrics.deliveryFailed(category, "GENERIC");
            assertThat(registry.get("conduit.delivery.failures").tag("category", category).counter().count())
                    .as(category).isEqualTo(1.0);
        }
    }

    @Test
    void unknownTagValuesBecomeOther() {
        metrics.deliveryFailed("TARGET_HTTP_ERROR status=503", "http://LEAK.example/x");
        metrics.recordDelivery("token-LEAK", null, Duration.ofMillis(1));
        metrics.deliveryFailed(null, "TELEGRAM");

        for (Meter meter : registry.getMeters()) {
            for (Tag tag : meter.getId().getTags()) {
                assertThat(tag.getValue()).as(meter.getId().toString())
                        .isIn("OTHER", "SSRF_BLOCKED", "TIMEOUT", "CONNECTION_FAILED",
                                "TARGET_HTTP_ERROR", "INTERNAL_ERROR", "DELIVERED", "DLQ_FAILED",
                                "DISCORD", "SLACK", "GENERIC", "WEBHOOK", "AUTH", "PASS", "FAIL", "ERROR",
                                "SUCCESS", "FAILURE")
                        .doesNotContain("LEAK");
            }
        }
        assertThat(registry.get("conduit.delivery.failures")
                .tag("category", "OTHER").tag("target_type", "OTHER").counter().count()).isEqualTo(2.0);
        assertThat(registry.get("conduit.delivery.latency")
                .tag("outcome", "OTHER").tag("target_type", "OTHER").timer().count()).isEqualTo(1);
    }
}
