package io.conduit.controller;

import io.conduit.entity.User;
import io.conduit.repository.UserRepository;
import io.conduit.security.TokenIssuer;
import io.conduit.security.TurnstileVerifier;
import io.conduit.support.TestTurnstile;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Login/register rate limits through the real controller, advice and filters (MockMvc).
// Low limits with a one-hour period, so practically nothing refills while a test runs.
// The limiter lives as long as this class's Spring context, so every test uses its own fake client IP
// (MockMvc lets us set remoteAddr) and its own emails: the tests cannot use up each other's buckets.
// Needs the Docker Postgres (port 5433). @Transactional rolls back the users created here.
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
@ExtendWith(OutputCaptureExtension.class)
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
class AuthRateLimitIntegrationTest {

    private static final String PASSWORD = "correct-horse-battery";
    // 198.51.100.0/24 is reserved for documentation, so it can never be a real client.
    private static final AtomicInteger NEXT_IP = new AtomicInteger(1);

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private TokenIssuer tokenIssuer;
    // Turnstile is not under test here: a mock's verify() does nothing, which means "pass".
    @MockitoBean
    private TurnstileVerifier turnstileVerifier;

    private static String newIp() {
        return "198.51.100." + NEXT_IP.getAndIncrement();
    }

    private static String uniqueEmail() {
        return "ratelimit-" + UUID.randomUUID() + "@example.test";
    }

    private ResultActions send(String path, String ip, String email, String password,
                               String forwardedFor) throws Exception {
        Map<String, String> body = path.endsWith("/register")
                ? Map.of("email", email, "password", password, "turnstileToken", TestTurnstile.DUMMY_TOKEN)
                : Map.of("email", email, "password", password);
        MockHttpServletRequestBuilder request = post(path)
                .with(r -> {
                    r.setRemoteAddr(ip);
                    return r;
                })
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(body));
        if (forwardedFor != null) {
            request.header("X-Forwarded-For", forwardedFor);
        }
        return mockMvc.perform(request);
    }

    private ResultActions login(String ip, String email, String password) throws Exception {
        return send("/api/auth/login", ip, email, password, null);
    }

    private ResultActions register(String ip, String email) throws Exception {
        return send("/api/auth/register", ip, email, PASSWORD, null);
    }

    private ResultActions forgot(String ip, String email) throws Exception {
        return mockMvc.perform(post("/api/auth/forgot-password")
                .with(r -> {
                    r.setRemoteAddr(ip);
                    return r;
                })
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        Map.of("email", email, "turnstileToken", TestTurnstile.DUMMY_TOKEN))));
    }

    private ResultActions changePassword(User user, String currentPassword) throws Exception {
        return mockMvc.perform(post("/api/auth/change-password")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenIssuer.issue(user))
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        Map.of("currentPassword", currentPassword, "newPassword", "another-password-1"))));
    }

    private ResultActions resend(User user) throws Exception {
        return mockMvc.perform(post("/api/auth/resend-verification")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + tokenIssuer.issue(user)));
    }

    // 429, Retry-After in whole seconds, and exactly the /api ApiError shape. Returns the body.
    private String assertRateLimited(ResultActions result) throws Exception {
        MockHttpServletResponse response = result.andExpect(status().isTooManyRequests()).andReturn().getResponse();

        assertThat(response.getHeader(HttpHeaders.RETRY_AFTER)).matches("[1-9][0-9]*");
        assertThat(MediaType.parseMediaType(response.getContentType()).equalsTypeAndSubtype(MediaType.APPLICATION_JSON))
                .isTrue();
        JsonNode body = objectMapper.readTree(response.getContentAsString());
        assertThat(body.propertyNames()).containsExactlyInAnyOrder("error", "message", "fields");
        assertThat(body.get("error").asString()).isEqualTo("rate_limited");
        assertThat(body.get("message").asString()).isEqualTo("Too many attempts, try again later");
        assertThat(body.get("fields").isNull()).isTrue();
        return response.getContentAsString();
    }

    @Test
    void sixthLoginForOneEmailIs429EvenWithTheCorrectPassword(CapturedOutput output) throws Exception {
        String ip = newIp();
        String email = uniqueEmail();
        userRepository.saveAndFlush(User.builder().email(email).passwordHash(passwordEncoder.encode(PASSWORD)).build());

        for (int i = 0; i < 5; i++) {
            login(ip, email, "wrong-password-" + i).andExpect(status().isUnauthorized());
        }

        assertRateLimited(login(ip, email, PASSWORD));
        assertThat(output.getAll())
                .contains("Auth request rate limited. endpoint=login scope=email")
                .doesNotContain(email)
                .doesNotContain(ip)
                .doesNotContain(PASSWORD);
    }

    @Test
    void otherEmailsFromTheSameIpWorkUntilTheIpLimitWithTheSameMessage(CapturedOutput output) throws Exception {
        String ip = newIp();
        String first = uniqueEmail();
        String second = uniqueEmail();

        for (int i = 0; i < 5; i++) {
            login(ip, first, PASSWORD).andExpect(status().isUnauthorized());
        }
        String emailLimitBody = assertRateLimited(login(ip, first, PASSWORD)); // 6th IP token: still counted

        // The IP has 8 tokens: 6 are used, so 2 more attempts get through.
        login(ip, second, PASSWORD).andExpect(status().isUnauthorized());
        login(ip, second, PASSWORD).andExpect(status().isUnauthorized());
        String ipLimitBody = assertRateLimited(login(ip, second, PASSWORD));

        assertThat(ipLimitBody).isEqualTo(emailLimitBody);
        assertThat(output.getAll())
                .contains("endpoint=login scope=ip")
                .doesNotContain(first)
                .doesNotContain(second)
                .doesNotContain(ip);
    }

    @Test
    void registerIsLimitedPerEmail() throws Exception {
        String email = uniqueEmail();

        // Different IPs, so only the email limit (2) can be the one that answers.
        register(newIp(), email).andExpect(status().isCreated());
        register(newIp(), email).andExpect(status().isConflict());
        assertRateLimited(register(newIp(), email));
    }

    @Test
    void registerIsLimitedPerIp() throws Exception {
        String ip = newIp();

        for (int i = 0; i < 3; i++) {
            register(ip, uniqueEmail()).andExpect(status().isCreated());
        }
        assertRateLimited(register(ip, uniqueEmail()));
    }

    @Test
    void fourthResendForOneUserIs429(CapturedOutput output) throws Exception {
        User user = userRepository.saveAndFlush(User.builder().email(uniqueEmail()).build());
        User other = userRepository.saveAndFlush(User.builder().email(uniqueEmail()).build());

        for (int i = 0; i < 3; i++) {
            resend(user).andExpect(status().isNoContent());
        }
        assertRateLimited(resend(user));

        // Per user, not per IP: another user from the same address is not affected.
        resend(other).andExpect(status().isNoContent());
        assertThat(output.getAll())
                .contains("Auth request rate limited. endpoint=resend scope=user")
                .doesNotContain(user.getEmail());
    }

    @Test
    void forgotPasswordIsLimitedPerEmailWhetherOrNotTheAccountExists() throws Exception {
        String known = uniqueEmail();
        userRepository.saveAndFlush(User.builder().email(known).build());

        for (String email : new String[]{known, uniqueEmail()}) {
            // Different IPs, so only the email limit (2) can be the one that answers.
            forgot(newIp(), email).andExpect(status().isNoContent());
            forgot(newIp(), email).andExpect(status().isNoContent());
            assertRateLimited(forgot(newIp(), email));
        }
    }

    @Test
    void forgotPasswordIsLimitedPerIp() throws Exception {
        String ip = newIp();

        for (int i = 0; i < 3; i++) {
            forgot(ip, uniqueEmail()).andExpect(status().isNoContent());
        }
        assertRateLimited(forgot(ip, uniqueEmail()));
    }

    @Test
    void thirdChangePasswordAttemptForOneUserIs429EvenWithTheCorrectPassword() throws Exception {
        User user = userRepository.saveAndFlush(
                User.builder().email(uniqueEmail()).passwordHash(passwordEncoder.encode(PASSWORD)).build());

        for (int i = 0; i < 2; i++) {
            changePassword(user, "wrong-password-" + i).andExpect(status().isBadRequest());
        }
        assertRateLimited(changePassword(user, PASSWORD));
    }

    @Test
    void xForwardedForIsIgnored() throws Exception {
        String ip = newIp();

        // A new email and a new forwarded address every time: only the real remoteAddr is counted.
        for (int i = 0; i < 8; i++) {
            send("/api/auth/login", ip, uniqueEmail(), PASSWORD, "203.0.113." + (i + 1))
                    .andExpect(status().isUnauthorized());
        }
        assertRateLimited(send("/api/auth/login", ip, uniqueEmail(), PASSWORD, "203.0.113.99"));
    }
}
