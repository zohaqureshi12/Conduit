package io.conduit.security;

import io.conduit.exception.InvalidTokenException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

// One place that answers "which user is calling?", whatever way they authenticated
// (JWT or API key). Controllers never need to know which one it was.
public final class CurrentUser {

    private CurrentUser() {
    }

    public static Long id(Authentication authentication) {
        if (authentication instanceof ApiKeyAuthenticationToken apiKeyAuth) {
            return apiKeyAuth.getUserId();
        }
        if (authentication instanceof JwtAuthenticationToken jwtAuth) {
            try {
                return Long.valueOf(jwtAuth.getToken().getSubject());
            } catch (NumberFormatException e) {
                // We only ever issue numeric subjects; anything else is not one of our tokens.
                throw new InvalidTokenException();
            }
        }
        throw new InvalidTokenException();
    }
}
