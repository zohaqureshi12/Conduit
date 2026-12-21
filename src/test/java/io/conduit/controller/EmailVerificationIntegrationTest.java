package io.conduit.controller;

import io.conduit.dto.RegisterRequest;
import io.conduit.repository.UserRepository;
import io.conduit.security.ApiKeyAuthenticationFilter;
import io.conduit.security.ApiKeys;
import io.conduit.security.RandomTokens;
import io.conduit.security.TokenIssuer;
import io.conduit.security.TurnstileVerifier;
import io.conduit.service.AuthService;
import io.conduit.support.FakeEmailSender;
import io.conduit.support.TestTurnstile;
import org.junit.jupiter.api.AfterEach;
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
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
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
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Register -> email -> verify, against the real Postgres (Docker, port 5433).
// NOT @Transactional on purpose: the email is sent after a real commit, which a rolled-back test
// transaction never does. So @AfterEach deletes the user instead (its tokens go with it: ON DELETE CASCADE).
// Same annotations and mock field as AuthIntegrationTest, so both share one Spring context.
@SpringBootTest
@AutoConfigureMockMvc
@ExtendWith(OutputCaptureExtension.class)
class EmailVerificationIntegrationTest {

    private static final String PASSWORD = "correct-horse-battery";
    private static final String SAFE_URL = "https://1.1.1.1/x"; // an IP literal needs no DNS
    private static final Pattern LINK = Pattern.compile("https?://\\S+/verify-email\\?token=([A-Za-z0-9_-]{43})\\s");

    private final String email = "verify-" + UUID.randomUUID() + "@example.test";

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private FakeEmailSender fakeEmailSender;
    @Autowired
    private AuthService authService;
    @Autowired
    private TokenIssuer tokenIssuer;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private PlatformTransactionManager transactionManager;
    @MockitoBean
    private TurnstileVerifier turnstileVerifier;

    @AfterEach
    void deleteUser() {
        jdbc.update("DELETE FROM users WHERE email = ?", email);
    }

    // ---- register sends the email -----------------------------------------------------------------

    @Test
    void registerSendsOneEmailAndItsTokenVerifiesTheUser(CapturedOutput output) throws Exception {
        register().andExpect(status().isCreated());

        assertThat(fakeEmailSender.sentTo(email)).singleElement().satisfies(mail -> {
            assertThat(mail.subject()).isEqualTo("Verify your email address");
            assertThat(mail.body())
                    .contains("expires in 24 hours")
                    .contains("If you didn't sign up, ignore this email");
        });
        String token = tokenFromEmail();
        assertThat(jdbc.queryForObject("SELECT t.token_hash FROM user_tokens t JOIN users u ON u.id = t.user_id "
                + "WHERE u.email = ?", String.class, email)).isEqualTo(ApiKeys.hash(token));
        assertThat(emailVerifiedAt()).isNull();

        verifyEmail(token).andExpect(status().isNoContent()).andExpect(content().string(""));

        assertThat(emailVerifiedAt()).isNotNull();
        assertThat(output.getAll()).doesNotContain(token).doesNotContain(ApiKeys.hash(token)).doesNotContain(email);
    }

    @Test
    void mailFailureStillGives201(CapturedOutput output) throws Exception {
        fakeEmailSender.failSends(true);

        register().andExpect(status().isCreated());

        assertThat(jdbc.queryForObject("SELECT count(*) FROM users WHERE email = ?", Integer.class, email)).isOne();
        assertThat(output.getAll()).contains("Verification email not sent userId=").doesNotContain(email)
                .doesNotContain("EmailSendException");
    }

    // Would fail if the listener ran right away (@EventListener) instead of after the commit.
    @Test
    void rolledBackRegisterSendsNoEmail() {
        new TransactionTemplate(transactionManager).executeWithoutResult(tx -> {
            authService.register(new RegisterRequest(email, PASSWORD, TestTurnstile.DUMMY_TOKEN));
            tx.setRollbackOnly();
        });

        assertThat(fakeEmailSender.sentTo(email)).isEmpty();
    }

    // ---- links that must not work -----------------------------------------------------------------

    @Test
    void usedTokenIsRejectedAndKeepsTheFirstVerificationTime() throws Exception {
        String token = insertUserWithToken("VERIFY_EMAIL", OffsetDateTime.now().plusHours(1));
        verifyEmail(token).andExpect(status().isNoContent());
        OffsetDateTime firstTime = emailVerifiedAt();

        assertInvalidLink(verifyEmail(token));

        assertThat(emailVerifiedAt()).isEqualTo(firstTime);
    }

    @Test
    void unknownTokenIsRejected() throws Exception {
        assertInvalidLink(verifyEmail(RandomTokens.generate()));
    }

    @Test
    void expiredTokenIsRejected() throws Exception {
        String token = insertUserWithToken("VERIFY_EMAIL", OffsetDateTime.now().minusSeconds(1));

        assertInvalidLink(verifyEmail(token));

        assertThat(emailVerifiedAt()).isNull();
    }

    @Test
    void passwordResetTokenCannotVerifyAnEmail() throws Exception {
        String token = insertUserWithToken("RESET_PASSWORD", OffsetDateTime.now().plusHours(1));

        assertInvalidLink(verifyEmail(token));

        assertThat(emailVerifiedAt()).isNull();
    }

    @Test
    void blankAndTooLongTokensAreValidationErrors() throws Exception {
        for (String token : List.of(" ", "a".repeat(101))) {
            verifyEmail(token)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("validation_failed"))
                    .andExpect(jsonPath("$.fields.token").exists());
        }
    }

    // ---- unverified users cannot create workflows ---------------------------------------------------

    @Test
    void creatingAWorkflowNeedsAVerifiedEmailWithJwtAndWithApiKey() throws Exception {
        register().andExpect(status().isCreated());
        String apiKey = ApiKeys.generate();
        jdbc.update("UPDATE users SET api_key_hash = ? WHERE email = ?", ApiKeys.hash(apiKey), email);

        assertEmailNotVerified(createWorkflow(withJwt(post("/api/workflows")), SAFE_URL));
        assertEmailNotVerified(createWorkflow(withKey(post("/api/workflows"), apiKey), SAFE_URL));

        verifyEmail(tokenFromEmail()).andExpect(status().isNoContent());

        createWorkflow(withJwt(post("/api/workflows")), SAFE_URL).andExpect(status().isCreated());
        createWorkflow(withKey(post("/api/workflows"), apiKey), SAFE_URL).andExpect(status().isCreated());
    }

    // 403 and not 400 unsafe_target_url: the SSRF check (and its DNS lookup) is never reached.
    @Test
    void unverifiedUserIsStoppedBeforeTheSsrfCheck() throws Exception {
        register().andExpect(status().isCreated());

        assertEmailNotVerified(createWorkflow(withJwt(post("/api/workflows")), "http://127.0.0.1/hook"));
    }

    @Test
    void meShowsWhetherTheEmailIsVerified() throws Exception {
        register().andExpect(status().isCreated());
        mockMvc.perform(withJwt(get("/api/auth/me")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.emailVerified").value(false));

        verifyEmail(tokenFromEmail()).andExpect(status().isNoContent());

        mockMvc.perform(withJwt(get("/api/auth/me")))
                .andExpect(status().isOk()).andExpect(jsonPath("$.emailVerified").value(true));
    }

    // ---- resend -----------------------------------------------------------------------------------

    @Test
    void resendReplacesTheOldLinkWithANewOne(CapturedOutput output) throws Exception {
        register().andExpect(status().isCreated());
        String oldToken = tokenFromEmail();

        resend().andExpect(status().isNoContent()).andExpect(content().string(""));

        assertThat(fakeEmailSender.sentTo(email)).hasSize(2);
        String newToken = tokenFromEmail();
        assertThat(newToken).isNotEqualTo(oldToken);
        assertInvalidLink(verifyEmail(oldToken));
        assertThat(emailVerifiedAt()).isNull();
        verifyEmail(newToken).andExpect(status().isNoContent());
        assertThat(emailVerifiedAt()).isNotNull();

        assertThat(output.getAll()).doesNotContain(email)
                .doesNotContain(oldToken).doesNotContain(ApiKeys.hash(oldToken))
                .doesNotContain(newToken).doesNotContain(ApiKeys.hash(newToken));
    }

    @Test
    void resendForAVerifiedUserSendsNothingAndCreatesNoToken() throws Exception {
        register().andExpect(status().isCreated());
        verifyEmail(tokenFromEmail()).andExpect(status().isNoContent());

        resend().andExpect(status().isNoContent());

        assertThat(fakeEmailSender.sentTo(email)).hasSize(1); // only the one from register
        assertThat(tokenCount()).isOne();                     // only the used one
    }

    @Test
    void resendWithFailingMailStillGives204(CapturedOutput output) throws Exception {
        register().andExpect(status().isCreated());
        fakeEmailSender.failSends(true);

        resend().andExpect(status().isNoContent());

        assertThat(output.getAll()).contains("Verification email not sent userId=").doesNotContain(email);
    }

    @Test
    void resendWithoutALoginGives401() throws Exception {
        mockMvc.perform(post("/api/auth/resend-verification")).andExpect(status().isUnauthorized());
    }

    // ---- concurrency ------------------------------------------------------------------------------

    // Repeated because one round could pass by luck, with the two requests simply running one after the other.
    @RepeatedTest(10)
    void twoParallelRequestsGiveExactlyOne204() throws Exception {
        String token = insertUserWithToken("VERIFY_EMAIL", OffsetDateTime.now().plusHours(1));
        CyclicBarrier startTogether = new CyclicBarrier(2);
        Callable<Integer> request = () -> {
            startTogether.await(5, TimeUnit.SECONDS);
            return verifyEmail(token).andReturn().getResponse().getStatus();
        };

        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            Future<Integer> first = pool.submit(request);
            Future<Integer> second = pool.submit(request);

            assertThat(List.of(first.get(10, TimeUnit.SECONDS), second.get(10, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(204, 400);
        }
        assertThat(emailVerifiedAt()).isNotNull();
    }

    // ---- helpers ----------------------------------------------------------------------------------

    private ResultActions register() throws Exception {
        return postJson("/api/auth/register",
                Map.of("email", email, "password", PASSWORD, "turnstileToken", TestTurnstile.DUMMY_TOKEN));
    }

    private ResultActions verifyEmail(String token) throws Exception {
        return postJson("/api/auth/verify-email", Map.of("token", token));
    }

    private ResultActions postJson(String path, Map<String, String> body) throws Exception {
        return mockMvc.perform(post(path)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(body)));
    }

    private ResultActions resend() throws Exception {
        return mockMvc.perform(withJwt(post("/api/auth/resend-verification")));
    }

    private ResultActions createWorkflow(MockHttpServletRequestBuilder request, String targetUrl) throws Exception {
        return mockMvc.perform(request
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(
                        Map.of("name", "verify test", "targetUrl", targetUrl, "targetType", "GENERIC"))));
    }

    private MockHttpServletRequestBuilder withJwt(MockHttpServletRequestBuilder request) {
        String jwt = tokenIssuer.issue(userRepository.findByEmail(email).orElseThrow());
        return request.header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt);
    }

    private static MockHttpServletRequestBuilder withKey(MockHttpServletRequestBuilder request, String apiKey) {
        return request.header(ApiKeyAuthenticationFilter.HEADER, apiKey);
    }

    private static void assertEmailNotVerified(ResultActions result) throws Exception {
        result.andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("email_not_verified"))
                .andExpect(jsonPath("$.message").value("Verify your email address before creating workflows"))
                .andExpect(jsonPath("$.fields").isEmpty());
    }

    private int tokenCount() {
        return jdbc.queryForObject("SELECT count(*) FROM user_tokens t JOIN users u ON u.id = t.user_id "
                + "WHERE u.email = ?", Integer.class, email);
    }

    // The same exact answer for every reason, so a caller cannot tell them apart.
    private static void assertInvalidLink(ResultActions result) throws Exception {
        result.andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_link"))
                .andExpect(jsonPath("$.message").value("Link is invalid or has expired"))
                .andExpect(jsonPath("$.fields").isEmpty());
    }

    // From the newest email, so after a resend this is the new token.
    private String tokenFromEmail() {
        Matcher matcher = LINK.matcher(fakeEmailSender.sentTo(email).getLast().body());
        assertThat(matcher.find()).as("email contains a verification link").isTrue();
        return matcher.group(1);
    }

    private String insertUserWithToken(String purpose, OffsetDateTime expiresAt) {
        String token = RandomTokens.generate();
        Long userId = jdbc.queryForObject("INSERT INTO users (email) VALUES (?) RETURNING id", Long.class, email);
        jdbc.update("INSERT INTO user_tokens (user_id, purpose, token_hash, expires_at) VALUES (?, ?, ?, ?)",
                userId, purpose, ApiKeys.hash(token), expiresAt);
        return token;
    }

    private OffsetDateTime emailVerifiedAt() {
        return jdbc.queryForObject("SELECT email_verified_at FROM users WHERE email = ?", OffsetDateTime.class, email);
    }
}
