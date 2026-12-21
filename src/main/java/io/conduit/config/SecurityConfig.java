package io.conduit.config;

import io.conduit.repository.UserRepository;
import io.conduit.security.ApiKeyAuthenticationFilter;
import io.conduit.security.TokenVersionJwtConverter;
import org.springframework.boot.health.actuate.endpoint.HealthEndpoint;
import org.springframework.boot.micrometer.metrics.actuate.endpoint.MetricsEndpoint;
import org.springframework.boot.security.autoconfigure.actuate.web.servlet.EndpointRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import tools.jackson.databind.ObjectMapper;

import java.util.List;

@Configuration
public class SecurityConfig {

    // Every JWT caller gets this authority, so a rule can say "JWT only" (API-key callers have AUTH_API_KEY).
    public static final String AUTH_JWT = "AUTH_JWT";

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, UserRepository userRepository,
                                                   ObjectMapper objectMapper) throws Exception {
        http
                // No cookies or sessions: every /api call carries its own token,
                // so there is no browser session for CSRF to abuse.
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(auth -> auth
                        // Public webhook ingest: it has its own checks (token, size, rate, HMAC).
                        .requestMatchers("/hooks/**").permitAll()
                        // Spring forwards unhandled errors to /error; blocking it would hide the real status.
                        .requestMatchers("/error").permitAll()
                        // Liveness/readiness probes on the main port: status only, read-only.
                        .requestMatchers(HttpMethod.GET, "/livez", "/readyz").permitAll()
                        // The management server (own port, 127.0.0.1) reuses this filter chain. This matcher
                        // only matches requests inside the management context when the ports differ, so it
                        // opens nothing on the main port: /actuator/** there falls to authenticated() below.
                        .requestMatchers(EndpointRequest.to(HealthEndpoint.class, MetricsEndpoint.class)).permitAll()
                        .requestMatchers(HttpMethod.POST, "/api/auth/register", "/api/auth/login",
                                "/api/auth/verify-email", "/api/auth/forgot-password",
                                "/api/auth/reset-password").permitAll()
                        // Managing API keys needs a logged-in user (JWT). A leaked API key must not be
                        // able to mint a new key or revoke the owner's key: API-key callers get 403.
                        .requestMatchers("/api/auth/api-key").hasAuthority(AUTH_JWT)
                        // Deny by default: /api/** and anything unknown need a JWT or an API key.
                        .anyRequest().authenticated())
                // Built here with "new", so it runs only inside this security chain (see the filter's comment).
                // Before the bearer-token filter, so a request with X-API-Key is decided by the key alone.
                .addFilterBefore(new ApiKeyAuthenticationFilter(userRepository, objectMapper),
                        BearerTokenAuthenticationFilter.class)
                // Validates "Authorization: Bearer <jwt>" with our JwtDecoder bean (HS256 only).
                // Then the converter checks the token version against the database.
                // Missing or bad tokens get 401 + a WWW-Authenticate header from Spring's entry point.
                .oauth2ResourceServer(oauth2 -> oauth2
                        .bearerTokenResolver(apiOnlyBearerTokenResolver())
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(
                                new TokenVersionJwtConverter(userRepository, jwtAuthenticationConverter()))));
        return http.build();
    }

    // Reads bearer tokens only on /api/**. A webhook sender may send its own Authorization
    // header; on /hooks/** that header must be ignored, not rejected with 401.
    private static BearerTokenResolver apiOnlyBearerTokenResolver() {
        DefaultBearerTokenResolver delegate = new DefaultBearerTokenResolver();
        return request -> {
            String path = request.getRequestURI().substring(request.getContextPath().length());
            return path.startsWith("/api/") ? delegate.resolve(request) : null;
        };
    }

    // Our tokens have no "scope" claim; instead every valid JWT gets the single AUTH_JWT authority.
    private static JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(
                jwt -> List.<GrantedAuthority>of(new SimpleGrantedAuthority(AUTH_JWT)));
        return converter;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
