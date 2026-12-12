package io.conduit.security;

import io.conduit.dto.ApiError;
import io.conduit.entity.User;
import io.conduit.repository.UserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.Optional;

// Authenticates /api/** requests that carry an "X-API-Key" header.
// Deliberately NOT a @Component: Spring Boot registers every Filter bean as a servlet filter
// for ALL requests. SecurityConfig creates it with "new" and adds it to the security chain only.
// Never logs the key or its hash.
public class ApiKeyAuthenticationFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-API-Key";

    private final UserRepository userRepository;
    private final ObjectMapper objectMapper;
    private final SecurityContextHolderStrategy contextHolder = SecurityContextHolder.getContextHolderStrategy();

    public ApiKeyAuthenticationFilter(UserRepository userRepository, ObjectMapper objectMapper) {
        this.userRepository = userRepository;
        this.objectMapper = objectMapper;
    }

    // Only the dashboard API. On /hooks/** an X-API-Key header from a sender means nothing to us.
    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return !path.startsWith("/api/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String apiKey = request.getHeader(HEADER);
        if (apiKey == null) {
            chain.doFilter(request, response); // no key: let the JWT filter handle it
            return;
        }
        // Two credentials at once is ambiguous: refuse instead of guessing which one wins.
        if (request.getHeader(HttpHeaders.AUTHORIZATION) != null) {
            reject(response, "ambiguous_credentials", "Send either X-API-Key or Authorization, not both");
            return;
        }
        Optional<User> user = userRepository.findByApiKeyHash(ApiKeys.hash(apiKey));
        if (user.isEmpty()) {
            // Stop here: a wrong key must not fall through to some other way of authenticating.
            reject(response, "invalid_api_key", "Invalid API key");
            return;
        }

        SecurityContext context = contextHolder.createEmptyContext();
        context.setAuthentication(new ApiKeyAuthenticationToken(user.get().getId()));
        contextHolder.setContext(context);
        try {
            chain.doFilter(request, response);
        } finally {
            // Stateless: nothing about this caller may leak into the next request on this thread.
            contextHolder.clearContext();
        }
    }

    private void reject(HttpServletResponse response, String error, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "ApiKey");
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), ApiError.of(error, message));
    }
}
