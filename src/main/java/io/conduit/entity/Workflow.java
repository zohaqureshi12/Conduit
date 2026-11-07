package io.conduit.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.OffsetDateTime;

@Entity
@Table(name = "workflows")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class Workflow {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(nullable = false, length = 120)
    private String name;

    @Column(name = "endpoint_token", nullable = false, unique = true, length = 64)
    private String endpointToken;

    @Column(name = "webhook_secret")
    private String webhookSecret;

    @Builder.Default
    @Column(name = "transform_mode", nullable = false, length = 20)
    private String transformMode = "TEMPLATE"; // TEMPLATE or AI

    @Column(columnDefinition = "TEXT")
    private String template;

    @Column(name = "ai_prompt", columnDefinition = "TEXT")
    private String aiPrompt;

    @Column(name = "target_url", nullable = false, length = 2048)
    private String targetUrl;

    @Builder.Default
    @Column(name = "target_type", nullable = false, length = 20)
    private String targetType = "GENERIC"; // DISCORD, SLACK or GENERIC

    @Column(name = "target_headers", columnDefinition = "TEXT")
    private String targetHeaders; // Encrypted JSON string

    @Builder.Default
    @Column(name = "rate_limit_per_min", nullable = false)
    private Integer rateLimitPerMin = 30;

    @Builder.Default
    @Column(name = "is_active", nullable = false)
    private Boolean isActive = true;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private OffsetDateTime createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    private OffsetDateTime updatedAt;
}