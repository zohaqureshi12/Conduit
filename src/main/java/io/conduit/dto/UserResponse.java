package io.conduit.dto;

public record UserResponse(Long id, String email, boolean emailVerified) {
}
