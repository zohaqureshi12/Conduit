package io.conduit.logging;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class MdcTaskDecoratorTest {

    private final MdcTaskDecorator decorator = new MdcTaskDecorator();

    @AfterEach
    void clearMdc() {
        MDC.clear();
    }

    @Test
    void taskSeesTheSubmittersRequestIdAndLeavesNothingBehind() throws Exception {
        AtomicReference<String> duringTask = new AtomicReference<>();
        AtomicReference<String> afterTask = new AtomicReference<>("not set");
        MDC.put(RequestIdFilter.MDC_KEY, "request-1");
        Runnable decorated = decorator.decorate(() -> duringTask.set(MDC.get(RequestIdFilter.MDC_KEY)));
        MDC.clear(); // the request has ended before the task starts

        try (ExecutorService oneThread = Executors.newSingleThreadExecutor()) {
            oneThread.submit(decorated).get(5, TimeUnit.SECONDS);
            oneThread.submit(() -> afterTask.set(MDC.get(RequestIdFilter.MDC_KEY))).get(5, TimeUnit.SECONDS);
        }

        assertThat(duringTask.get()).isEqualTo("request-1");
        assertThat(afterTask.get()).isNull();
    }
}
