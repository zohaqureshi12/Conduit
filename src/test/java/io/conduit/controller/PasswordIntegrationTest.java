package io.conduit.controller;

import com.jayway.jsonpath.JsonPath;
import io.conduit.exception.CaptchaFailedException;
import io.conduit.security.ApiKeyAuthenticationFilter;
import io.conduit.security.ApiKeys;
import io.conduit.security.RandomTokens;
import io.conduit.security.TurnstileVerifier;
import io.conduit.support.FakeEmailSender;
import io.conduit.support.TestTurnstile;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import tools.jackson.databind.ObjectMapper;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Forgot, reset and change password against the real Postgres (Docker, port 5433).
// NOT @Transactional, for the same reasons as EmailVerificationIntegrationTest: emails go out after a real
// commit, and the parallel tests need several connections. Shares its Spring context with that class.
@SpringBootTest
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class PasswordIntegrationTest {

    private static final String OLD_PASSWORD = "old-password-LEAK1";
    private static final String NEW_PASSWORD = "new-password-LEAK2";
    private static final Pattern LINK =
            Pattern.compile("https?://\\S+/reset-password\\?token=([A-Za-z0-9_-]{43})\\s");

    private final String email = "password-" + UUID.randomUUID() + "@example.test";
    private Long userId;

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private FakeEmailSender fakeEmailSender;
    @MockitoBean
    private TurnstileVerifier turnstileVerifier;

    @BeforeEach
    void createUser() {
        userId = jdbc.queryForObject("INSERT INTO users (email, password_hash) VALUES (?, ?) RETURNING id",
                Long.class, email, passwordEncoder.encode(OLD_PASSWORD));
    }

    @AfterEach
    void deleteUser() {
        jdbc.update("DELETE FROM users WHERE id = ?", userId);
    }

    // ---- forgot -----------------------------------------------------------------------------------

    @Test
    void forgotAnswersTheSameForKnownAndUnknownEmailsButOnlyEmailsTheKnownOne() throws Exception {
        String unknown = "nobody-" + UUID.randomUUID() + "@example.test";

        forgot(email).andExpect(status().isNoContent()).andExpect(content().string(""));
        forgot(unknown).andExpect(status().isNoContent()).andExpect(content().string(""));

        assertThat(fakeEmailSender.sentTo(unknown)).isEmpty();
        assertThat(fakeEmailSender.sentTo(email)).singleElement().satisfies(mail -> {
            assertThat(mail.subject()).isEqualTo("Reset your password");
            assertThat(mail.body()).contains("expires in 1 hour").contains("ignore this email");
        });
    }

    @Test
    void forgotNeedsThePassedTurnstileCheck() throws Exception {
        postJson("/api/auth/forgot-password", Map.of("email", email))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fields.turnstileToken").exists());

        doThrow(new CaptchaFailedException()).when(turnstileVerifier).verify(anyString(), anyString());
        forgot(email).andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("captcha_failed"));

        assertThat(fakeEmailSender.sentTo(email)).isEmpty();
    }

    @Test
    void forgotStillGives204WhenTheMailServerIsDown(CapturedOutput output) throws Exception {
        fakeEmailSender.failSends(true);

        forgot(email).andExpect(status().isNoContent());

        assertThat(output.getAll()).contains("Password reset email not sent userId=").doesNotContain(email);
    }

    // ---- reset ------------------------------------------------------------------------------------

    @Test
    void resetSetsThePasswordLogsOutOldJwtsAndVerifiesTheEmail(CapturedOutput output) throws Exception {
        String oldJwt = loginJwt(OLD_PASSWORD);
        String apiKey = ApiKeys.generate();
        jdbc.update("UPDATE users SET api_key_hash = ? WHERE id = ?", ApiKeys.hash(apiKey), userId);
        me(oldJwt).andExpect(status().isOk()).andExpect(jsonPath("$.emailVerified").value(false));
        forgot(email).andExpect(status().isNoContent());
        String token = tokenFromEmail();

        reset(token, NEW_PASSWORD).andExpect(status().isNoContent()).andExpect(content().string(""));

        me(oldJwt).andExpect(status().isUnauthorized());
        login(OLD_PASSWORD).andExpect(status().isUnauthorized());
        me(loginJwt(NEW_PASSWORD)).andExpect(status().isOk()).andExpect(jsonPath("$.emailVerified").value(true));
        // API keys do not depend on the password.
        mockMvc.perform(get("/api/auth/me").header(ApiKeyAuthenticationFilter.HEADER, apiKey))
                .andExpect(status().isOk());
        assertPasswordChangedEmailWasSent();

        assertThat(output.getAll()).doesNotContain(email)
                .doesNotContain(token).doesNotContain(ApiKeys.hash(token))
                .doesNotContain(OLD_PASSWORD).doesNotContain(NEW_PASSWORD).doesNotContain(oldJwt);
    }

    @Test
    void unusableTokensGiveTheSame400AndChangeNothing() throws Exception {
        String used = insertToken("RESET_PASSWORD", OffsetDateTime.now().plusHours(1));
        jdbc.update("UPDATE user_tokens SET used_at = now() WHERE token_hash = ?", ApiKeys.hash(used));
        String expired = insertToken("RESET_PASSWORD", OffsetDateTime.now().minusSeconds(1));
        String wrongPurpose = insertToken("VERIFY_EMAIL", OffsetDateTime.now().plusHours(1));

        for (String token : List.of(used, expired, wrongPurpose, RandomTokens.generate())) {
            assertInvalidLink(reset(token, NEW_PASSWORD));
        }

        login(OLD_PASSWORD).andExpect(status().isOk());
        assertThat(tokenVersion()).isZero();
        // The verification token was not used up by the attempt.
        postJson("/api/auth/verify-email", Map.of("token", wrongPurpose)).andExpect(status().isNoContent());
    }

    @Test
    void tokenWorksOnlyOnce() throws Exception {
        forgot(email);
        String token = tokenFromEmail();
        reset(token, NEW_PASSWORD).andExpect(status().isNoContent());

        assertInvalidLink(reset(token, "another-password"));

        login(NEW_PASSWORD).andExpect(status().isOk());
    }

    @Test
    void secondForgotCancelsTheFirstLink() throws Exception {
        forgot(email);
        String first = tokenFromEmail();
        forgot(email);
        String second = tokenFromEmail();

        assertInvalidLink(reset(first, NEW_PASSWORD));
        reset(second, NEW_PASSWORD).andExpect(status().isNoContent());
    }

    @Test
    void newPasswordFollowsTheRegisterRulesAndARejectedOneDoesNotUseUpTheToken() throws Exception {
        String token = insertToken("RESET_PASSWORD", OffsetDateTime.now().plusHours(1));

        // Too short; too long; 40 characters but 80 bytes.
        for (String bad : List.of("short", "x".repeat(73), "\u00e9".repeat(40))) {
            reset(token, bad)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("validation_failed"));
        }

        reset(token, NEW_PASSWORD).andExpect(status().isNoContent());
    }

    // ---- parallel requests ------------------------------------------------------------------------

    @RepeatedTest(5)
    void twoParallelResetsWithTheSameTokenGiveExactlyOne204() throws Exception {
        String token = insertToken("RESET_PASSWORD", OffsetDateTime.now().plusHours(1));

        assertThat(inParallel(() -> reset(token, NEW_PASSWORD), () -> reset(token, NEW_PASSWORD)))
                .containsExactlyInAnyOrder(204, 400);
        assertThat(tokenVersion()).isEqualTo(1);
    }

    // Without "user row first" each request could hold its own token and wait for the other's (deadlock: 500).
    @RepeatedTest(5)
    void twoParallelResetsWithDifferentTokensGiveExactlyOne204() throws Exception {
        String one = insertToken("RESET_PASSWORD", OffsetDateTime.now().plusHours(1));
        String two = insertToken("RESET_PASSWORD", OffsetDateTime.now().plusHours(1));

        assertThat(inParallel(() -> reset(one, NEW_PASSWORD), () -> reset(two, NEW_PASSWORD)))
                .containsExactlyInAnyOrder(204, 400);
        assertThat(tokenVersion()).isEqualTo(1);
    }

    // The two services lock in opposite order; they are safe because they never touch each other's tokens.
    @RepeatedTest(5)
    void resetAndEmailVerificationInParallelBothSucceed() throws Exception {
        String resetToken = insertToken("RESET_PASSWORD", OffsetDateTime.now().plusHours(1));
        String verifyToken = insertToken("VERIFY_EMAIL", OffsetDateTime.now().plusHours(1));

        assertThat(inParallel(() -> reset(resetToken, NEW_PASSWORD),
                () -> postJson("/api/auth/verify-email", Map.of("token", verifyToken))))
                .containsExactly(204, 204);
        assertThat(tokenVersion()).isEqualTo(1);
    }

    // ---- change -----------------------------------------------------------------------------------

    @Test
    void changeWithTheWrongCurrentPasswordGives400AndChangesNothing() throws Exception {
        String jwt = loginJwt(OLD_PASSWORD);

        change(jwt, "not-my-password", NEW_PASSWORD)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("wrong_password"))
                .andExpect(jsonPath("$.message").value("Current password is incorrect"));

        me(jwt).andExpect(status().isOk());
        login(OLD_PASSWORD).andExpect(status().isOk());
        assertThat(fakeEmailSender.sentTo(email)).isEmpty();
    }

    @Test
    void changeSetsThePasswordAndLogsOutOldJwts(CapturedOutput output) throws Exception {
        String jwt = loginJwt(OLD_PASSWORD);

        change(jwt, OLD_PASSWORD, NEW_PASSWORD).andExpect(status().isNoContent());

        me(jwt).andExpect(status().isUnauthorized());
        login(OLD_PASSWORD).andExpect(status().isUnauthorized());
        me(loginJwt(NEW_PASSWORD)).andExpect(status().isOk());
        assertPasswordChangedEmailWasSent();
        assertThat(output.getAll()).doesNotContain(email)
                .doesNotContain(OLD_PASSWORD).doesNotContain(NEW_PASSWORD);
    }

    @Test
    void changeWithoutALoginGives401() throws Exception {
        postJson("/api/auth/change-password",
                Map.of("currentPassword", OLD_PASSWORD, "newPassword", NEW_PASSWORD))
                .andExpect(status().isUnauthorized());
    }

    // ---- helpers ----------------------------------------------------------------------------------

    private interface Request {
        ResultActions send() throws Exception;
    }

    // Starts both requests at the same moment and returns their status codes, in order.
    private static List<Integer> inParallel(Request first, Request second) throws Exception {
        CyclicBarrier startTogether = new CyclicBarrier(2);
        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            Future<Integer> one = pool.submit(statusOf(first, startTogether));
            Future<Integer> two = pool.submit(statusOf(second, startTogether));
            return List.of(one.get(10, TimeUnit.SECONDS), two.get(10, TimeUnit.SECONDS));
        }
    }

    private static Callable<Integer> statusOf(Request request, CyclicBarrier startTogether) {
        return () -> {
            startTogether.await(5, TimeUnit.SECONDS);
            return request.send().andReturn().getResponse().getStatus();
        };
    }

    private ResultActions forgot(String address) throws Exception {
        return postJson("/api/auth/forgot-password",
                Map.of("email", address, "turnstileToken", TestTurnstile.DUMMY_TOKEN));
    }

    private ResultActions reset(String token, String newPassword) throws Exception {
        return postJson("/api/auth/reset-password", Map.of("token", token, "newPassword", newPassword));
    }

    private ResultActions change(String jwt, String currentPassword, String newPassword) throws Exception {
        return mockMvc.perform(json(post("/api/auth/change-password"),
                Map.of("currentPassword", currentPassword, "newPassword", newPassword))
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt));
    }

    private ResultActions login(String password) throws Exception {
        return postJson("/api/auth/login", Map.of("email", email, "password", password));
    }

    private String loginJwt(String password) throws Exception {
        String body = login(password).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        return JsonPath.read(body, "$.accessToken");
    }

    private ResultActions me(String jwt) throws Exception {
        return mockMvc.perform(get("/api/auth/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt));
    }

    private ResultActions postJson(String path, Map<String, String> body) throws Exception {
        return mockMvc.perform(json(post(path), body));
    }

    private MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder request, Map<String, String> body) {
        return request.contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(body));
    }

    private static void assertInvalidLink(ResultActions result) throws Exception {
        result.andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_link"))
                .andExpect(jsonPath("$.message").value("Link is invalid or has expired"));
    }

    private void assertPasswordChangedEmailWasSent() {
        assertThat(fakeEmailSender.sentTo(email))
                .filteredOn(mail -> mail.subject().equals("Your password was changed"))
                .singleElement()
                .satisfies(mail -> assertThat(mail.body()).contains("review your API keys").doesNotContain("http"));
    }

    // From the newest email.
    private String tokenFromEmail() {
        Matcher matcher = LINK.matcher(fakeEmailSender.sentTo(email).getLast().body());
        assertThat(matcher.find()).as("email contains a reset link").isTrue();
        return matcher.group(1);
    }

    private String insertToken(String purpose, OffsetDateTime expiresAt) {
        String token = RandomTokens.generate();
        jdbc.update("INSERT INTO user_tokens (user_id, purpose, token_hash, expires_at) VALUES (?, ?, ?, ?)",
                userId, purpose, ApiKeys.hash(token), expiresAt);
        return token;
    }

    private int tokenVersion() {
        return jdbc.queryForObject("SELECT token_version FROM users WHERE id = ?", Integer.class, userId);
    }
}
