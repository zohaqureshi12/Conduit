package io.conduit.service;

import io.conduit.entity.ExecutionLog;
import io.conduit.entity.Workflow;
import io.conduit.repository.ExecutionLogRepository;
import io.conduit.repository.WorkflowRepository;
import io.conduit.security.SsrfValidator;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.time.OffsetDateTime;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class WebhookService {

    private final WorkflowRepository workflowRepository;
    private final ExecutionLogRepository executionLogRepository;
    private final SsrfValidator ssrfValidator;
    private final RestClient restClient = RestClient.create();

    public ResponseEntity<String> processWebhook(String endpointToken, String rawPayload) {
        long startTime = System.currentTimeMillis();
        String executionUuid = UUID.randomUUID().toString();

        // 1. Find workflow by endpoint token
        Workflow workflow = workflowRepository.findByEndpointToken(endpointToken)
                .orElse(null);

        if (workflow == null || !workflow.getIsActive()) {
            log.warn("Webhook received for invalid or inactive token: {}", endpointToken);
            return ResponseEntity.status(404).body("Workflow not found or inactive");
        }

        // 2. Perform SSRF Safety Check
        if (!ssrfValidator.isSafeUrl(workflow.getTargetUrl())) {
            log.error("SSRF Blocked: Workflow ID {} tried to target unsafe URL: {}", workflow.getId(), workflow.getTargetUrl());
            saveExecutionLog(workflow, executionUuid, rawPayload, "DLQ_FAILED", 0,
                    "Blocked by SSRF protection: Target URL resolves to a restricted network.", startTime);
            return ResponseEntity.status(400).body("Target URL violates security policy");
        }

        // 3. Forward Webhook to Target URL (Synchronous MVP)
        int statusCode = 500;
        String status = "DELIVERED";
        String errorMessage = null;

        try {
            var response = restClient.post()
                    .uri(workflow.getTargetUrl())
                    .header("Content-Type", "application/json")
                    .header("X-Conduit-Execution-Id", executionUuid)
                    .body(rawPayload)
                    .retrieve()
                    .toBodilessEntity();

            statusCode = response.getStatusCode().value();
            if (statusCode >= 400) {
                status = "RETRYING";
            }
        } catch (Exception e) {
            log.error("Failed to deliver webhook to target URL: {}", workflow.getTargetUrl(), e);
            status = "DLQ_FAILED";
            errorMessage = e.getMessage();
        }

        // 4. Save Execution Log
        saveExecutionLog(workflow, executionUuid, rawPayload, status, statusCode, errorMessage, startTime);

        if (status.equals("DELIVERED")) {
            return ResponseEntity.ok("Webhook processed successfully");
        } else {
            return ResponseEntity.status(502).body("Webhook delivery failed: " + errorMessage);
        }
    }

    private void saveExecutionLog(Workflow workflow, String uuid, String payload, String status,
                                  int httpStatus, String error, long startTime) {
        long latency = System.currentTimeMillis() - startTime;

        ExecutionLog logEntry = ExecutionLog.builder()
                .executionUuid(uuid)
                .workflow(workflow)
                .status(status)
                .transformMode(workflow.getTransformMode())
                .rawPayload(payload)
                .httpStatusCode(httpStatus)
                .errorMessage(error)
                .attemptCount(1)
                .latencyMs(latency)
                .completedAt(OffsetDateTime.now())
                .build();

        executionLogRepository.save(logEntry);
    }
}