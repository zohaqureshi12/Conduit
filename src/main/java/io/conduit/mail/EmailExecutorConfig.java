package io.conduit.mail;

import io.conduit.logging.MdcTaskDecorator;
import io.conduit.metrics.ConduitMetrics;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.concurrent.RejectedExecutionHandler;

// The threads that send email, so a slow mail server never delays a request.
// Small and bounded: during a mail outage extra emails are dropped instead of filling the memory.
// Every Spring test gets a synchronous executor instead (see FakeEmailSenderContextCustomizerFactory).
@Slf4j
@Configuration
@EnableAsync
public class EmailExecutorConfig {

    public static final String EMAIL_EXECUTOR = "emailExecutor";

    static final int THREADS = 2;
    static final int QUEUE_CAPACITY = 100;
    private static final int SHUTDOWN_WAIT_SECONDS = 20;

    @Bean(EMAIL_EXECUTOR)
    public ThreadPoolTaskExecutor emailExecutor(ConduitMetrics metrics) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setThreadNamePrefix("email-");
        executor.setCorePoolSize(THREADS);
        executor.setMaxPoolSize(THREADS);
        executor.setQueueCapacity(QUEUE_CAPACITY);
        executor.setTaskDecorator(new MdcTaskDecorator());
        executor.setRejectedExecutionHandler(dropAndCount(metrics));
        // Send what is already queued before the app stops. A crash still loses it; the user can ask again.
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(SHUTDOWN_WAIT_SECONDS);
        return executor;
    }

    // Runs on the request thread when the queue is full (or the app is stopping). Java's default handler
    // throws; this one does not, so no exception can reach the caller.
    private static RejectedExecutionHandler dropAndCount(ConduitMetrics metrics) {
        return (task, pool) -> {
            log.warn("Email dropped reason={}", pool.isShutdown() ? "SHUTTING_DOWN" : "QUEUE_FULL");
            metrics.emailFailed();
        };
    }
}
