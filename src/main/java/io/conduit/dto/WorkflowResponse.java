package io.conduit.dto;

import io.conduit.entity.Workflow;

import java.time.OffsetDateTime;

// What the API shows about a workflow. The webhook secret and target headers are never
// included, only whether they are set.
public record WorkflowResponse(
        Long id,
        String name,
        String endpointToken,
        String targetUrl,
        String targetType,
        String transformMode,
        String template,
        Boolean isActive,
        boolean hasSecret,
        boolean hasHeaders,
        OffsetDateTime createdAt,
        OffsetDateTime updatedAt
) {

    // Reads only columns of the workflow row; never touches the lazy "user" relation,
    // which would cost an extra query (or fail outside a transaction).
    public static WorkflowResponse from(Workflow w) {
        return new WorkflowResponse(
                w.getId(),
                w.getName(),
                w.getEndpointToken(),
                w.getTargetUrl(),
                w.getTargetType(),
                w.getTransformMode(),
                w.getTemplate(),
                w.getIsActive(),
                w.getWebhookSecret() != null && !w.getWebhookSecret().isEmpty(),
                w.getTargetHeaders() != null && !w.getTargetHeaders().isEmpty(),
                w.getCreatedAt(),
                w.getUpdatedAt());
    }
}
