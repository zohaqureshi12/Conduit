package io.conduit.metrics;

import io.conduit.service.DeliveryErrorClassifier;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Set;

// The one place that knows Conduit's own meter names and tag values.
// Every tag value goes through an allow-list: a tag can only ever hold one of a few fixed words,
// never a workflow id, user id, token, URL or anything from the request. Unknown values become
// OTHER, so a bug elsewhere cannot leak data into a metric or create thousands of meters.
// Read on the management port only: 127.0.0.1:<management port>/actuator/metrics.
@Component
public class ConduitMetrics {

    public static final String DELIVERY_LATENCY = "conduit.delivery.latency";
    public static final String DELIVERY_FAILURES = "conduit.delivery.failures";
    public static final String RATE_LIMIT_REJECTIONS = "conduit.ratelimit.rejections";
    public static final String EXECUTION_LOG_SAVE_FAILURES = "conduit.executionlog.save.failures";
    public static final String CAPTCHA_VERIFICATIONS = "conduit.captcha.verifications";
    public static final String EMAIL_SENT = "conduit.email.sent";

    public static final String TAG_OUTCOME = "outcome";
    public static final String TAG_TARGET_TYPE = "target_type";
    public static final String TAG_CATEGORY = "category";
    // On RATE_LIMIT_REJECTIONS: which limit answered 429.
    public static final String TAG_SOURCE = "source";
    public static final String SOURCE_WEBHOOK = "WEBHOOK";
    public static final String SOURCE_AUTH = "AUTH";
    // On CAPTCHA_VERIFICATIONS: PASS, FAIL (token rejected) or ERROR (check could not be completed).
    // On EMAIL_SENT: SUCCESS or FAILURE.
    public static final String TAG_RESULT = "result";
    public static final String OTHER = "OTHER";

    private static final Set<String> OUTCOMES = Set.of("DELIVERED", "DLQ_FAILED");
    // Same values as the CHECK constraint on workflows.target_type.
    private static final Set<String> TARGET_TYPES = Set.of("DISCORD", "SLACK", "GENERIC");

    private final MeterRegistry registry;
    private final Counter webhookRateLimitRejections;
    private final Counter authRateLimitRejections;
    private final Counter executionLogSaveFailures;
    private final Counter captchaPassed;
    private final Counter captchaFailed;
    private final Counter captchaError;
    private final Counter emailSent;
    private final Counter emailFailed;

    public ConduitMetrics(MeterRegistry registry) {
        this.registry = registry;
        // Registered up front so /actuator/metrics shows them (at 0) before the first 429.
        // Same name, same tag key, so they add up to one total and can be split by source.
        this.webhookRateLimitRejections = Counter.builder(RATE_LIMIT_REJECTIONS)
                .description("Requests rejected with 429 by a rate limit")
                .tag(TAG_SOURCE, SOURCE_WEBHOOK)
                .register(registry);
        this.authRateLimitRejections = Counter.builder(RATE_LIMIT_REJECTIONS)
                .description("Requests rejected with 429 by a rate limit")
                .tag(TAG_SOURCE, SOURCE_AUTH)
                .register(registry);
        // Also up front: a visible 0 means "no failures", a missing meter could mean "not measured".
        this.executionLogSaveFailures = Counter.builder(EXECUTION_LOG_SAVE_FAILURES)
                .description("Execution log rows that could not be saved, whatever the delivery outcome")
                .register(registry);
        this.captchaPassed = captchaCounter("PASS");
        this.captchaFailed = captchaCounter("FAIL");
        this.captchaError = captchaCounter("ERROR");
        this.emailSent = emailCounter("SUCCESS");
        this.emailFailed = emailCounter("FAILURE");
    }

    // Time of the outbound HTTP call only (not lookup, template or database work).
    public void recordDelivery(String outcome, String targetType, Duration elapsed) {
        Timer.builder(DELIVERY_LATENCY)
                .description("Duration of the outbound delivery HTTP call")
                .tag(TAG_OUTCOME, allowed(OUTCOMES, outcome))
                .tag(TAG_TARGET_TYPE, allowed(TARGET_TYPES, targetType))
                .register(registry)
                .record(elapsed);
    }

    // category: one of DeliveryErrorClassifier.CATEGORIES (use categoryOf to strip the status number).
    public void deliveryFailed(String category, String targetType) {
        Counter.builder(DELIVERY_FAILURES)
                .description("Deliveries that ended as DLQ_FAILED, by failure category")
                .tag(TAG_CATEGORY, allowed(DeliveryErrorClassifier.CATEGORIES, category))
                .tag(TAG_TARGET_TYPE, allowed(TARGET_TYPES, targetType))
                .register(registry)
                .increment();
    }

    // Webhook ingest (per-workflow limit).
    public void rateLimitRejected() {
        webhookRateLimitRejections.increment();
    }

    // POST /api/auth/login, /register and /forgot-password (per-IP and per-email limits),
    // /resend-verification and /change-password (per user).
    public void authRateLimitRejected() {
        authRateLimitRejections.increment();
    }

    public void executionLogSaveFailed() {
        executionLogSaveFailures.increment();
    }

    // Cloudflare Turnstile checks on POST /api/auth/register and /forgot-password.
    public void captchaPassed() {
        captchaPassed.increment();
    }

    public void captchaFailed() {
        captchaFailed.increment();
    }

    public void captchaError() {
        captchaError.increment();
    }

    // Emails handed to the SMTP server (SUCCESS) or not (FAILURE).
    public void emailSent() {
        emailSent.increment();
    }

    public void emailFailed() {
        emailFailed.increment();
    }

    private Counter emailCounter(String result) {
        return Counter.builder(EMAIL_SENT)
                .description("Emails sent through SMTP, by result")
                .tag(TAG_RESULT, result)
                .register(registry);
    }

    private Counter captchaCounter(String result) {
        return Counter.builder(CAPTCHA_VERIFICATIONS)
                .description("Cloudflare Turnstile verifications by result")
                .tag(TAG_RESULT, result)
                .register(registry);
    }

    // Set.contains(null) throws for Set.of(...), hence the null check.
    private static String allowed(Set<String> allowList, String value) {
        return value != null && allowList.contains(value) ? value : OTHER;
    }
}
