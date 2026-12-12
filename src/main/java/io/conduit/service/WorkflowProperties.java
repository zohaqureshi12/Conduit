package io.conduit.service;

import jakarta.validation.constraints.Positive;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

// Workflow limits (conduit.workflows.*).
@Validated
@ConfigurationProperties(prefix = "conduit.workflows")
public record WorkflowProperties(
        @DefaultValue("10") @Positive int maxPerUser
) {
}
