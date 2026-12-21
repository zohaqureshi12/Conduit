package io.conduit.controller;

import io.conduit.repository.ExecutionLogRepository;
import io.conduit.repository.UserRepository;
import io.conduit.security.ApiKeys;
import io.conduit.security.HmacVerifier;
import io.conduit.security.SsrfValidator;
import io.conduit.security.TurnstileVerifier;
import io.conduit.support.TestTurnstile;
import io.conduit.support.TestUsers;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublisher;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doThrow;

// The error contract (step 6.7): our own errors are fixed text/plain on /hooks/** and ApiError JSON
// on /api/**, whatever the caller's Accept header says.
// A real server, not MockMvc: an exception that escapes every handler only becomes a 500 in Tomcat.
// Needs the Docker Postgres (port 5433). Rows are deleted by hand (the user cascades to the rest).
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class ErrorContractIntegrationTest {

    private static final String EXCEPTION_MESSAGE = "LEAKMESSAGE from an unexpected bug";
    private static final String BROKEN_URL = "https://contract-test.invalid/hook";
    // The real SSRF guard blocks loopback, so this delivery fails without any network call.
    private static final String BLOCKED_URL = "http://127.0.0.1/hook";
    private static final int MAX_BODY_BYTES = 1_048_576; // conduit.ingest.max-body-bytes
    private static final String ANY = "*/*";
    private static final String JSON = "application/json";
    private static final String TEXT = "text/plain";

    private final String token = "contract" + hex();
    private final String email = "contract-" + hex() + "@example.test";
    private final String apiKey = ApiKeys.generate();
    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private ObjectMapper objectMapper;
    // Not used here. Declaring the same two spies (same field names) as
    // WebhookLogSaveFailureIntegrationTest lets Spring reuse that class's cached context.
    @MockitoSpyBean
    private ExecutionLogRepository executionLogRepository;
    @MockitoSpyBean
    private SsrfValidator ssrfValidator;
    // Turnstile passes (a mock's verify() does nothing). Also in WebhookLogSaveFailureIntegrationTest.
    @MockitoBean
    private TurnstileVerifier turnstileVerifier;

    private Long userId;

    @BeforeEach
    void setUp() {
        userId = jdbc.queryForObject("INSERT INTO users (email, api_key_hash) VALUES (?, ?) RETURNING id",
                Long.class, email, ApiKeys.hash(apiKey));
    }

    @AfterEach
    void cleanUp() {
        if (userId != null) {
            jdbc.update("DELETE FROM users WHERE id = ?", userId);
        }
    }

    // ---- /hooks: text/plain, exact body -----------------------------------------------------------

    @Test
    void hooksUnknownAndInactiveTokenGiveTheSame404() throws Exception {
        assertText(hook("unknown" + hex(), ANY, "{}"), 404, "Workflow not found or inactive");

        createWorkflow(BLOCKED_URL, null, false);
        assertText(hook(token, ANY, "{}"), 404, "Workflow not found or inactive");
    }

    @Test
    void hooks404IgnoresAcceptJson() throws Exception {
        assertText(hook("unknown" + hex(), JSON, "{}"), 404, "Workflow not found or inactive");
    }

    @Test
    void hooks413ByContentLength() throws Exception {
        // Refused by BodySizeLimitFilter before the controller.
        assertText(hook(token, JSON, BodyPublishers.ofByteArray(new byte[MAX_BODY_BYTES + 1])),
                413, "Body too large");
    }

    @Test
    void hooks413WhenChunked() throws Exception {
        // An unknown length is sent chunked, so the limit is hit while reading: BodyTooLargeAdvice answers.
        assertText(hook(token, JSON, BodyPublishers.ofInputStream(
                () -> new ByteArrayInputStream(new byte[MAX_BODY_BYTES + 1]))), 413, "Body too large");
    }

    @Test
    void hooks429() throws Exception {
        createWorkflow(BLOCKED_URL, null, true);

        // Invalid JSON uses up the rate limit (capacity 60) without any delivery.
        HttpResponse<String> response = hook(token, JSON, "not json");
        for (int i = 0; i < 120 && response.statusCode() != 429; i++) {
            response = hook(token, JSON, "not json");
        }

        assertText(response, 429, "Too many requests");
        assertThat(response.headers().firstValue("Retry-After")).isPresent();
    }

    @Test
    void hooks401BadSignature() throws Exception {
        createWorkflow(BLOCKED_URL, "test-only-secret", true);

        assertText(send(request("/hooks/" + token, JSON)
                .header(HmacVerifier.HEADER_NAME, "sha256=" + hex() + hex())
                .POST(BodyPublishers.ofString("{}"))), 401, "Invalid signature");
    }

    @Test
    void hooks400InvalidJson() throws Exception {
        createWorkflow(BLOCKED_URL, null, true);

        assertText(hook(token, JSON, "not json"), 400, "Payload must be valid JSON");
    }

    @Test
    void hooks400EmptyBody() throws Exception {
        assertText(hook(token, JSON, BodyPublishers.noBody()), 400, "Unreadable request body");
    }

    @Test
    void hooks502DeliveryFailure() throws Exception {
        createWorkflow(BLOCKED_URL, null, true);

        assertText(hook(token, JSON, "{}"), 502, "Webhook delivery failed");
    }

    @Test
    void hooks500Unhandled(CapturedOutput output) throws Exception {
        createWorkflow(BROKEN_URL, null, true);
        breakTheSsrfCheck();

        assertText(hook(token, ANY, "{}"), 500, "Internal error");
        assertText(hook(token, JSON, "{}"), 500, "Internal error");
        assertOnlyTheClassNameIsLogged(output);
    }

    // ---- /api: ApiError JSON ----------------------------------------------------------------------

    @Test
    void api400Validation() throws Exception {
        for (String accept : new String[]{ANY, TEXT}) {
            JsonNode body = assertJson(register(accept, "{\"email\":\"\",\"password\":\"long-enough-1\"}"),
                    400, "validation_failed", "Request body is invalid");
            assertThat(body.get("fields").has("email")).isTrue();
        }
    }

    @Test
    void api400MalformedJson() throws Exception {
        assertJson(register(ANY, "{\"email\":"), 400, "malformed_request", "Unreadable request body");
        assertJson(register(TEXT, "{\"email\":"), 400, "malformed_request", "Unreadable request body");
    }

    @Test
    void api404Workflow() throws Exception {
        assertJson(getMissingWorkflow(ANY), 404, "workflow_not_found", "Workflow not found");
        // Before step 6.7 these could not be written as JSON, so the exception escaped every handler.
        assertJson(getMissingWorkflow(TEXT), 404, "workflow_not_found", "Workflow not found");
        assertJson(getMissingWorkflow("text/html"), 404, "workflow_not_found", "Workflow not found");
    }

    @Test
    void api409DuplicateEmail() throws Exception {
        assertJson(register(ANY, "{\"email\":\"" + email + "\",\"password\":\"long-enough-1\","
                        + "\"turnstileToken\":\"" + TestTurnstile.DUMMY_TOKEN + "\"}"),
                409, "email_taken", "Email already registered");
    }

    @Test
    void api401BadApiKey() throws Exception {
        assertJson(send(request("/api/workflows", TEXT).header("X-API-Key", ApiKeys.generate()).GET()),
                401, "invalid_api_key", "Invalid API key");
    }

    @Test
    void api500Unhandled(CapturedOutput output) throws Exception {
        // Otherwise the 403 for unverified users would answer before the SSRF check is reached.
        TestUsers.markVerified(userRepository, userRepository.findById(userId).orElseThrow());
        breakTheSsrfCheck();

        assertJson(createWorkflowOverApi(ANY), 500, "internal_error", "Internal error");
        assertJson(createWorkflowOverApi(TEXT), 500, "internal_error", "Internal error");
        assertOnlyTheClassNameIsLogged(output);
    }

    // ---- assertions -------------------------------------------------------------------------------

    private static void assertText(HttpResponse<String> response, int status, String body) {
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(contentType(response).equalsTypeAndSubtype(MediaType.TEXT_PLAIN))
                .as("Content-Type %s", contentType(response)).isTrue();
        assertThat(response.body()).isEqualTo(body);
    }

    private JsonNode assertJson(HttpResponse<String> response, int status, String error, String message) {
        assertThat(response.statusCode()).isEqualTo(status);
        assertThat(contentType(response).equalsTypeAndSubtype(MediaType.APPLICATION_JSON))
                .as("Content-Type %s", contentType(response)).isTrue();
        JsonNode body = objectMapper.readTree(response.body());
        // The same three names every time; "fields" is null unless it is a validation error.
        assertThat(body.propertyNames()).containsExactlyInAnyOrder("error", "message", "fields");
        assertThat(body.get("error").asString()).isEqualTo(error);
        assertThat(body.get("message").asString()).isEqualTo(message);
        assertThat(body.get("fields").isNull()).isEqualTo(!error.equals("validation_failed"));
        return body;
    }

    // The response bodies are compared exactly above, so only the log is left to check.
    private static void assertOnlyTheClassNameIsLogged(CapturedOutput output) {
        assertThat(output.getAll())
                .contains("Unhandled exception: IllegalStateException")
                .doesNotContain(EXCEPTION_MESSAGE);
    }

    private static MediaType contentType(HttpResponse<String> response) {
        return MediaType.parseMediaType(response.headers().firstValue("Content-Type").orElseThrow());
    }

    // ---- requests and data ------------------------------------------------------------------------

    // Both sides call the SSRF check outside any try block, so one broken method gives both 500s.
    // Only this one URL is affected, and Spring resets the spy after each test.
    private void breakTheSsrfCheck() {
        doThrow(new IllegalStateException(EXCEPTION_MESSAGE)).when(ssrfValidator).isSafeUrl(BROKEN_URL);
    }

    private void createWorkflow(String targetUrl, String secret, boolean active) {
        jdbc.update("INSERT INTO workflows (user_id, name, endpoint_token, target_url, webhook_secret, is_active) "
                + "VALUES (?, 'contract test', ?, ?, ?, ?)", userId, token, targetUrl, secret, active);
    }

    private HttpResponse<String> hook(String hookToken, String accept, String body) throws Exception {
        return hook(hookToken, accept, BodyPublishers.ofString(body));
    }

    private HttpResponse<String> hook(String hookToken, String accept, BodyPublisher body) throws Exception {
        return send(request("/hooks/" + hookToken, accept).POST(body));
    }

    private HttpResponse<String> register(String accept, String body) throws Exception {
        return send(request("/api/auth/register", accept).POST(BodyPublishers.ofString(body)));
    }

    private HttpResponse<String> getMissingWorkflow(String accept) throws Exception {
        return send(request("/api/workflows/" + Long.MAX_VALUE, accept).header("X-API-Key", apiKey).GET());
    }

    private HttpResponse<String> createWorkflowOverApi(String accept) throws Exception {
        return send(request("/api/workflows", accept).header("X-API-Key", apiKey)
                .POST(BodyPublishers.ofString("{\"name\":\"contract\",\"targetType\":\"GENERIC\",\"targetUrl\":\""
                        + BROKEN_URL + "\"}")));
    }

    private HttpRequest.Builder request(String path, String accept) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Content-Type", JSON)
                .header("Accept", accept);
    }

    private HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
        return http.send(request.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static String hex() {
        return UUID.randomUUID().toString().replace("-", "");
    }
}
