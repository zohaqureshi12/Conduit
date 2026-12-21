package io.conduit.logging;

import org.slf4j.MDC;
import org.springframework.core.task.TaskDecorator;

import java.util.Map;

// Gives a background task the MDC (request id) of the thread that submitted it. The MDC belongs to one
// thread, so without this the log lines of a background task would have no request id.
public class MdcTaskDecorator implements TaskDecorator {

    @Override
    public Runnable decorate(Runnable task) {
        // Runs on the submitting thread.
        Map<String, String> context = MDC.getCopyOfContextMap();
        return () -> {
            // Runs on the pool thread.
            if (context != null) {
                MDC.setContextMap(context);
            }
            try {
                task.run();
            } finally {
                // Pool threads are reused: the id must not leak into the next task.
                MDC.clear();
            }
        };
    }
}
