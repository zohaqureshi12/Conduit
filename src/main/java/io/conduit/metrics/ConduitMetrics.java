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

    public static final String TAG_OUTCOME = "outcome";
    public static final String TAG_TARGET_TYPE = "target_type";
    public static final String TAG_CATEGORY = "category";
    public static final String OTHER = "OTHER";

    private static final Set<String> OUTCOMES = Set.of("DELIVERED", "DLQ_FAILED");
    // Same values as the CHECK constraint on workflows.target_type.
    private static final Set<String> TARGET_TYPES = Set.of("DISCORD", "SLACK", "GENERIC");

    private final MeterRegistry registry;
    private final Counter rateLimitRejections;
    private final Counter executionLogSaveFailures;

    public ConduitMetrics(MeterRegistry registry) {
        this.registry = registry;
        // Registered up front so /actuator/metrics shows it (at 0) before the first 429.
        this.rateLimitRejections = Counter.builder(RATE_LIMIT_REJECTIONS)
                .description("Webhooks rejected with 429 by the per-workflow rate limit")
                .register(registry);
        // Also up front: a visible 0 means "no failures", a missing meter could mean "not measured".
        this.executionLogSaveFailures = Counter.builder(EXECUTION_LOG_SAVE_FAILURES)
                .description("Execution log rows that could not be saved, whatever the delivery outcome")
                .register(registry);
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

    public void rateLimitRejected() {
        rateLimitRejections.increment();
    }

    public void executionLogSaveFailed() {
        executionLogSaveFailures.increment();
    }

    // Set.contains(null) throws for Set.of(...), hence the null check.
    private static String allowed(Set<String> allowList, String value) {
        return value != null && allowList.contains(value) ? value : OTHER;
    }
}
