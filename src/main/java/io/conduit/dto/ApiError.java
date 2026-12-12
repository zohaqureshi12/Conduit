package io.conduit.dto;

import java.util.Map;

// JSON error body for /api endpoints. "fields" is only filled for validation errors.
public record ApiError(String error, String message, Map<String, String> fields) {

    public static ApiError of(String error, String message) {
        return new ApiError(error, message, null);
    }
}
