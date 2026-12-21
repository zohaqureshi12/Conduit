package io.conduit.controller;

import io.conduit.exception.CaptchaFailedException;
import io.conduit.exception.CaptchaUnavailableException;
import io.conduit.repository.UserRepository;
import io.conduit.security.TurnstileVerifier;
import io.conduit.support.TestTurnstile;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Turnstile on POST /api/auth/register through the real controller and advice. The verifier is a
// Mockito mock (no Cloudflare call); a mock's verify() does nothing, which means "pass".
// The annotations, properties and mock field are exactly those of AuthRateLimitIntegrationTest, so the
// two classes share one Spring context (and one rate limiter: hence a different IP range here).
// Needs the Docker Postgres (port 5433). @Transactional rolls back the users created here.
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
@TestPropertySource(properties = {
        "conduit.auth.rate-limit.login-per-ip.capacity=8",
        "conduit.auth.rate-limit.login-per-ip.period=1h",
        "conduit.auth.rate-limit.login-per-email.capacity=5",
        "conduit.auth.rate-limit.login-per-email.period=1h",
        "conduit.auth.rate-limit.register-per-ip.capacity=3",
        "conduit.auth.rate-limit.register-per-ip.period=1h",
        "conduit.auth.rate-limit.register-per-email.capacity=2",
        "conduit.auth.rate-limit.register-per-email.period=1h",
        "conduit.auth.rate-limit.resend-per-user.capacity=3",
        "conduit.auth.rate-limit.resend-per-user.period=1h",
        "conduit.auth.rate-limit.forgot-per-ip.capacity=3",
        "conduit.auth.rate-limit.forgot-per-ip.period=1h",
        "conduit.auth.rate-limit.forgot-per-email.capacity=2",
        "conduit.auth.rate-limit.forgot-per-email.period=1h",
        "conduit.auth.rate-limit.change-password-per-user.capacity=2",
        "conduit.auth.rate-limit.change-password-per-user.period=1h"
})
class RegisterTurnstileIntegrationTest {

    private static final String PASSWORD = "correct-horse-battery";
    // 192.0.2.0/24 is reserved for documentation; AuthRateLimitIntegrationTest uses 198.51.100.0/24.
    private static final AtomicInteger NEXT_IP = new AtomicInteger(1);

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private UserRepository userRepository;
    @MockitoBean
    private TurnstileVerifier turnstileVerifier;

    private static String newIp() {
        return "192.0.2." + NEXT_IP.getAndIncrement();
    }

    private static String uniqueEmail() {
        return "turnstile-" + UUID.randomUUID() + "@example.test";
    }

    private ResultActions register(String ip, String email, String turnstileToken) throws Exception {
        Map<String, String> body = new HashMap<>();
        body.put("email", email);
        body.put("password", PASSWORD);
        if (turnstileToken != null) {
            body.put("turnstileToken", turnstileToken);
        }
        return mockMvc.perform(post("/api/auth/register")
                .with(r -> {
                    r.setRemoteAddr(ip);
                    return r;
                })
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(body)));
    }

    @Test
    void passingCheckRegistersAndSendsTheTokenAndIp() throws Exception {
        String ip = newIp();
        String email = uniqueEmail();

        register(ip, email, TestTurnstile.DUMMY_TOKEN).andExpect(status().isCreated());

        verify(turnstileVerifier).verify(TestTurnstile.DUMMY_TOKEN, ip);
        assertThat(userRepository.existsByEmail(email)).isTrue();
    }

    @Test
    void failedCheckIs400AndCreatesNoUser() throws Exception {
        String email = uniqueEmail();
        doThrow(new CaptchaFailedException()).when(turnstileVerifier).verify(anyString(), anyString());

        register(newIp(), email, TestTurnstile.DUMMY_TOKEN)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("captcha_failed"))
                .andExpect(jsonPath("$.message").value("Bot check failed, please try again"))
                .andExpect(jsonPath("$.fields").isEmpty());

        assertThat(userRepository.existsByEmail(email)).isFalse();
    }

    @Test
    void unavailableCheckIs503AndCreatesNoUser() throws Exception {
        String email = uniqueEmail();
        doThrow(new CaptchaUnavailableException()).when(turnstileVerifier).verify(anyString(), anyString());

        register(newIp(), email, TestTurnstile.DUMMY_TOKEN)
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("captcha_unavailable"))
                .andExpect(jsonPath("$.message").value("Bot check is temporarily unavailable, try again later"))
                .andExpect(jsonPath("$.fields").isEmpty());

        assertThat(userRepository.existsByEmail(email)).isFalse();
    }

    @Test
    void missingTokenIsAValidationErrorAndCloudflareIsNotAsked() throws Exception {
        register(newIp(), uniqueEmail(), null)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("validation_failed"))
                .andExpect(jsonPath("$.fields.turnstileToken").exists());

        verifyNoInteractions(turnstileVerifier);
    }

    @Test
    void requestBlockedByTheRateLimitNeverReachesCloudflare() throws Exception {
        String ip = newIp();

        for (int i = 0; i < 3; i++) {
            register(ip, uniqueEmail(), TestTurnstile.DUMMY_TOKEN).andExpect(status().isCreated());
        }
        register(ip, uniqueEmail(), TestTurnstile.DUMMY_TOKEN).andExpect(status().isTooManyRequests());

        verify(turnstileVerifier, times(3)).verify(anyString(), anyString());
    }
}
