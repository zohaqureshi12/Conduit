package io.conduit.service;

import io.conduit.entity.ExecutionLog;
import io.conduit.entity.Workflow;
import io.conduit.repository.ExecutionLogRepository;
import io.conduit.repository.WorkflowRepository;
import io.conduit.security.HmacVerifier;
import io.conduit.security.OutputSanitizer;          // NEW SANITIZER
import io.conduit.security.RateLimitDecision;
import io.conduit.security.SsrfValidator;
import io.conduit.security.WorkflowRateLimiter;
import io.conduit.template.DestinationFormatter;
import io.conduit.template.TemplateEngine;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class WebhookService {

    private final WorkflowRepository workflowRepository;
    private final ExecutionLogRepository executionLogRepository;
    private final SsrfValidator ssrfValidator;
    private final ObjectMapper objectMapper;
    private final TemplateEngine templateEngine;
    private final DestinationFormatter destinationFormatter;
    private final OutputSanitizer outputSanitizer;       // NEW SANITIZER
    private final WorkflowRateLimiter rateLimiter;
    private final RestClient restClient = buildRestClient();

    private static RestClient buildRestClient() {
        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
        factory.setReadTimeout(Duration.ofSeconds(5));
        return RestClient.builder().requestFactory(factory).build();
    }

    // requestId: the id RequestIdFilter gave this request; it becomes the executionUuid, so the
    // X-Request-Id header, the log lines and the execution row all share one id.
    // Passed in explicitly (never read from the MDC); null when called outside a web request.
    public ResponseEntity<String> processWebhook(String endpointToken, byte[] rawBody, String signatureHeader,
                                                 String requestId) {
        long startTime = System.currentTimeMillis();
        String executionUuid = (requestId == null || requestId.isBlank())
                ? UUID.randomUUID().toString()
                : requestId;

        // 1. Find workflow (same response for unknown and inactive)
        Workflow workflow = workflowRepository.findByEndpointToken(endpointToken).orElse(null);
        if (workflow == null || !workflow.getIsActive()) {
            log.warn("Webhook rejected: unknown or inactive token");
            return ResponseEntity.status(404).body("Workflow not found or inactive");
        }

        // 1b. Rate limit per workflow. Rejected requests write no execution log.
        RateLimitDecision rateLimit = rateLimiter.tryAcquire(workflow.getId());
        if (!rateLimit.allowed()) {
            log.warn("Webhook rejected: rate limited. workflowId={}", workflow.getId());
            return ResponseEntity.status(429)
                    .header(HttpHeaders.RETRY_AFTER, String.valueOf(rateLimit.retryAfterSeconds()))
                    .body("Too many requests");
        }

        // 1c. HMAC signature, only when the workflow has a secret. Checked over the raw bytes.
        // One response for every failure, so callers cannot tell which check failed.
        // Never log the secret, the signature or the header value.
        String secret = workflow.getWebhookSecret();
        if (secret != null && !secret.isBlank()
                && !HmacVerifier.verify(secret, rawBody, signatureHeader)) {
            log.warn("Webhook rejected: invalid signature. workflowId={}", workflow.getId());
            return ResponseEntity.status(401)
                    .contentType(MediaType.TEXT_PLAIN)
                    .body("Invalid signature");
        }

        // Decode only after verification. Invalid UTF-8 bytes become U+FFFD (lenient, by choice).
        String rawPayload = new String(rawBody, StandardCharsets.UTF_8);

        // 2. Payload must be valid JSON (stored in a jsonb column)
        if (!isValidJson(rawPayload)) {
            log.warn("Webhook rejected: invalid JSON. workflowId={}", workflow.getId());
            return ResponseEntity.status(400).body("Payload must be valid JSON");
        }

        // 3. SSRF check
        if (!ssrfValidator.isSafeUrl(workflow.getTargetUrl())) {
            log.error("SSRF blocked. workflowId={} executionUuid={}", workflow.getId(), executionUuid);
            saveExecutionLog(workflow, executionUuid, rawPayload, null, "DLQ_FAILED", null,
                    "Blocked by SSRF protection", startTime);
            // Same generic 502 as any delivery failure: the reason stays in the log row, not the response.
            return deliveryFailed(executionUuid);
        }

        Integer statusCode = null;
        String status;
        String errorMessage = null;
        String body = null;

        // 4 + 5 share one try, so a bug in template/sanitize/format also ends as DLQ_FAILED + 502,
        // never as a 500 with a framework stack trace.
        try {
            // 4. Build the message text, clean it, then put it in the destination format
            String text = outputSanitizer.sanitize(buildText(workflow, rawPayload)); // NEW SANITIZER
            body = destinationFormatter.format(workflow.getTargetType(), text);

            // 5. Deliver (synchronous MVP)
            var response = restClient.post()
                    .uri(workflow.getTargetUrl())
                    .contentType(MediaType.APPLICATION_JSON)
                    .header("X-Conduit-Execution-Id", executionUuid)
                    .body(body)
                    .retrieve()
                    .toBodilessEntity();

            statusCode = response.getStatusCode().value();
            if (response.getStatusCode().is2xxSuccessful()) {
                status = "DELIVERED";
            } else {
                status = "DLQ_FAILED";
                errorMessage = "Target responded with HTTP " + statusCode;
            }
        } catch (RestClientResponseException e) {
            statusCode = e.getStatusCode().value();
            status = "DLQ_FAILED";
            errorMessage = "Target responded with HTTP " + statusCode;
        } catch (RuntimeException e) {
            // Class name only: exception messages can contain the target URL or payload data.
            status = "DLQ_FAILED";
            errorMessage = "Delivery failed: " + e.getClass().getSimpleName();
        }

        if (!"DELIVERED".equals(status)) {
            // Do not log the exception object: its message can contain the target URL (a secret).
            log.error("Delivery failed. workflowId={} executionUuid={} error={}",
                    workflow.getId(), executionUuid, errorMessage);
        }

        // 6. Save execution log
        saveExecutionLog(workflow, executionUuid, rawPayload, body, status, statusCode, errorMessage, startTime);

        if ("DELIVERED".equals(status)) {
            return ResponseEntity.ok("Webhook processed successfully");
        }
        return deliveryFailed(executionUuid);
    }

    private static ResponseEntity<String> deliveryFailed(String executionUuid) {
        return ResponseEntity.status(502)
                .body("Webhook delivery failed (execution " + executionUuid + ")");
    }

    // Template if the workflow has one, otherwise the payload itself as text
    private String buildText(Workflow workflow, String rawPayload) {
        String template = workflow.getTemplate();
        if (template == null || template.isBlank()) {
            return rawPayload;
        }
        return templateEngine.render(template, rawPayload);
    }

    private boolean isValidJson(String payload) {
        if (payload == null || payload.isBlank()) {
            return false;
        }
        try {
            return !objectMapper.readTree(payload).isMissingNode();
        } catch (JacksonException e) {
            return false;
        }
    }

    // A failed save must not turn into a 500 with a stack trace (which could contain payload data).
    // The response stays whatever the delivery outcome decided.
    private void saveExecutionLog(Workflow workflow, String uuid, String payload, String transformed,
                                  String status, Integer httpStatus, String error, long startTime) {
        try {
            persistExecutionLog(workflow, uuid, payload, transformed, status, httpStatus, error, startTime);
        } catch (RuntimeException e) {
            log.error("Execution log save failed. workflowId={} executionUuid={} error={}",
                    workflow.getId(), uuid, e.getClass().getSimpleName());
        }
    }

    private void persistExecutionLog(Workflow workflow, String uuid, String payload, String transformed,
                                     String status, Integer httpStatus, String error, long startTime) {
        long latency = System.currentTimeMillis() - startTime;

        ExecutionLog logEntry = ExecutionLog.builder()
                .executionUuid(uuid)
                .workflow(workflow)
                .status(status)
                .transformMode(workflow.getTransformMode())
                .rawPayload(payload)
                .transformedPayload(transformed)
                .httpStatusCode(httpStatus)
                .errorMessage(error)
                .attemptCount(1)
                .latencyMs(latency)
                .completedAt(OffsetDateTime.now())
                .build();

        executionLogRepository.save(logEntry);
    }
}