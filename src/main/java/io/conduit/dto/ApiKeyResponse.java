package io.conduit.dto;

// Returned exactly once, right after the key is generated.
public record ApiKeyResponse(String apiKey) {
}
