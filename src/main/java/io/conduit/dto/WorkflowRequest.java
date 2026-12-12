package io.conduit.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

// The ONLY fields a client may set. Anything else in the JSON body (userId, endpointToken,
// transformMode, ...) has no field here, so it can never reach the entity (mass assignment).
public record WorkflowRequest(
        @NotBlank @Size(max = 120) String name,
        @NotBlank @Size(max = 2048) String targetUrl,
        // A String + @Pattern (not an enum) so a bad value is a normal 400 validation error,
        // and the DB CHECK constraint is never reached (which would be a 500).
        @NotNull @Pattern(regexp = "DISCORD|SLACK|GENERIC", message = "must be DISCORD, SLACK or GENERIC")
        String targetType,
        // null or blank = send the raw payload.
        @Size(max = 10000) String template,
        // Write-only. On PUT: null = keep, "" = remove.
        @Size(max = 255) String webhookSecret,
        // null = true on create, keep on PUT.
        Boolean isActive
) {
}
