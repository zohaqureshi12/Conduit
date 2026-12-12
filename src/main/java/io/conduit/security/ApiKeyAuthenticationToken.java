package io.conduit.security;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;

// "This request was authenticated with an API key for user X". Holds the user id only,
// never the key itself, so the key cannot leak through toString() or the security context.
public class ApiKeyAuthenticationToken extends AbstractAuthenticationToken {

    public static final String AUTHORITY = "AUTH_API_KEY";

    private final Long userId;

    public ApiKeyAuthenticationToken(Long userId) {
        super(List.of(new SimpleGrantedAuthority(AUTHORITY)));
        this.userId = userId;
        setAuthenticated(true);
    }

    public Long getUserId() {
        return userId;
    }

    @Override
    public Object getPrincipal() {
        return userId;
    }

    @Override
    public Object getCredentials() {
        return null;
    }
}
