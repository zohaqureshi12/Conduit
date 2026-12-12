package io.conduit.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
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
                        .requestMatchers(HttpMethod.POST, "/api/auth/register", "/api/auth/login").permitAll()
                        // Deny by default: /api/** and anything unknown need a valid token.
                        .anyRequest().authenticated())
                // Validates "Authorization: Bearer <jwt>" with our JwtDecoder bean (HS256 only).
                // Missing or bad tokens get 401 + a WWW-Authenticate header from Spring's entry point.
                .oauth2ResourceServer(oauth2 -> oauth2
                        .bearerTokenResolver(apiOnlyBearerTokenResolver())
                        .jwt(Customizer.withDefaults()));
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

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
