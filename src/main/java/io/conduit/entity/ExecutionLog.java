package io.conduit.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;

import java.time.OffsetDateTime;

@Entity
@Table(name = "execution_logs")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ExecutionLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "execution_uuid", nullable = false, unique = true, length = 36)
    private String executionUuid;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "workflow_id", nullable = false)
    private Workflow workflow;

    @Column(nullable = false, length = 20)
    private String status = "PENDING"; // PENDING, PROCESSING, DELIVERED, RETRYING, DLQ_FAILED

    @Column(name = "transform_mode", nullable = false, length = 20)
    private String transformMode;

    @Column(name = "raw_payload", columnDefinition = "jsonb")
    private String rawPayload; // Stored as JSON string

    @Column(name = "payload_truncated", nullable = false)
    private Boolean payloadTruncated = false;

    @Column(name = "transformed_payload", columnDefinition = "TEXT")
    private String transformedPayload;

    @Column(name = "used_fallback", nullable = false)
    private Boolean usedFallback = false;

    @Column(name = "http_status_code")
    private Integer httpStatusCode;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "attempt_count", nullable = false)
    private Integer attemptCount = 0;

    @Column(name = "latency_ms")
    private Long latencyMs;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private OffsetDateTime createdAt;

    @Column(name = "completed_at")
    private OffsetDateTime completedAt;
}