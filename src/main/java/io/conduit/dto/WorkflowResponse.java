package io.conduit.dto;

import io.conduit.entity.Workflow;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;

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
                utc(w.getCreatedAt()),
                utc(w.getUpdatedAt()));
    }

    // Same instant, shown in UTC ("...Z"). Needed because after create/update Hibernate hands
    // back the timestamp it generated in the JVM's own zone (e.g. +05:30), while values read
    // from Postgres come back as UTC. Converting here makes every response consistent.
    private static OffsetDateTime utc(OffsetDateTime time) {
        return time == null ? null : time.withOffsetSameInstant(ZoneOffset.UTC);
    }
}
