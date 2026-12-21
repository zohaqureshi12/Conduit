package io.conduit.logging;

import io.conduit.entity.ExecutionLog;
import io.conduit.entity.User;
import io.conduit.entity.Workflow;
import io.conduit.repository.ExecutionLogRepository;
import io.conduit.repository.UserRepository;
import io.conduit.repository.WorkflowRepository;
import io.conduit.security.ApiKeys;
import io.conduit.security.TurnstileVerifier;
import io.conduit.support.FakeEmailSender;
import io.conduit.support.TestTurnstile;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tag;
import org.apache.logging.log4j.LogManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;

// Leak regression test (step 6.3): secret values must never show up in a log line, a response
// (body or header), execution_logs.error_message or (step 6.5) a meter name or tag.
// A real server (RANDOM_PORT), not MockMvc: Tomcat's request parsing and its /error pass only
// happen on a real server, and both leaked before this step. OutputCaptureExtension captures
// System.out for the whole JVM, so log lines from Tomcat's threads are seen too.
// Needs the Docker Postgres (port 5433). No @Transactional (the server commits on its own
// threads), so @AfterEach deletes the users; the schema cascades to workflows and execution rows.
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class LogLeakIntegrationTest {

    // Unique markers: if one appears anywhere, that value leaked.
    private final String token = "LEAKTOKEN" + hex();
    private final String unknownToken = "LEAKUNKNOWN" + hex();
    private final String targetUrl = "http://127.0.0.1/LEAKURL" + hex(); // loopback: SSRF guard blocks it
    private final String signature = hex() + hex();                       // 64 hex chars: a real-looking HMAC
    private final String webhookSecret = "LEAKSECRET" + hex();
    private final String payloadValue = "LEAKPAYLOAD" + hex();
    private final String garbageJwt = "LEAKJWT" + hex() + ".x.y";
    private final String jwtSubject = "LEAKJWTSUB" + hex();
    private final String apiKey = "cdt_LEAKAPIKEY" + hex();
    private final String password = "LEAKPASS" + hex();
    private final String email = "leakemail" + hex() + "@example.test";

    private final List<String> markers = new ArrayList<>(List.of(
            token, unknownToken, targetUrl, "LEAKURL", signature, webhookSecret, payloadValue,
            garbageJwt, jwtSubject, apiKey, password, email));
    private final List<String> responses = new ArrayList<>();   // status, headers and body of every response
    private final List<Long> userIds = new ArrayList<>();

    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;
    @Autowired
    private WorkflowRepository workflowRepository;
    @Autowired
    private ExecutionLogRepository executionLogRepository;
    @Autowired
    private MeterRegistry meterRegistry;
    @Autowired
    private FakeEmailSender fakeEmailSender;
    // A spy (real bean, one method replaced in the race test) for the duplicate-email flow.
    @MockitoSpyBean
    private UserRepository userRepository;
    // Turnstile passes (a mock's verify() does nothing), so the register flow reaches the database.
    @MockitoBean
    private TurnstileVerifier turnstileVerifier;

    private static String hex() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    @AfterEach
    void deleteTestData() {
        userIds.forEach(userRepository::deleteById);
        userRepository.findByEmail(email).ifPresent(userRepository::delete);
    }

    // ---- helpers -------------------------------------------------------------------------------

    private Workflow createWorkflow(String secret, String target) {
        User user = userRepository.saveAndFlush(User.builder().email("leak-owner-" + hex() + "@example.test").build());
        userIds.add(user.getId());
        return workflowRepository.save(Workflow.builder()
                .user(user)
                .name("leak test")
                .endpointToken(token)
                .webhookSecret(secret)
                .targetUrl(target)
                .build());
    }

    private HttpResponse<String> send(HttpRequest.Builder request) throws IOException, InterruptedException {
        HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        responses.add(response.statusCode() + " " + response.headers().map() + " " + response.body());
        return response;
    }

    private HttpRequest.Builder post(String path, String json) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json));
    }

    private HttpRequest.Builder get(String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET();
    }

    private void assertNoMarkerAnywhere(CapturedOutput output) {
        String everything = output.getAll() + "\n" + String.join("\n", responses);
        for (String marker : markers) {
            assertThat(everything).as("leaked marker %s", marker).doesNotContain(marker);
        }
        assertNoMarkerInMetrics();
    }

    // Step 6.5: meter names and tags are readable on the management port, so they must not leak either.
    private void assertNoMarkerInMetrics() {
        for (Meter meter : meterRegistry.getMeters()) {
            Meter.Id id = meter.getId();
            StringBuilder text = new StringBuilder(id.getName());
            for (Tag tag : id.getTags()) {
                text.append(' ').append(tag.getKey()).append('=').append(tag.getValue());
            }
            for (String marker : markers) {
                assertThat(text.toString()).as("marker %s leaked into a meter", marker).doesNotContain(marker);
            }
        }
    }

    // ---- flows ---------------------------------------------------------------------------------

    @Test
    void unknownToken(CapturedOutput output) throws Exception {
        HttpResponse<String> response = send(post("/hooks/" + unknownToken, "{\"note\":\"" + payloadValue + "\"}"));

        assertThat(response.statusCode()).isEqualTo(404);
        assertNoMarkerAnywhere(output);
    }

    @Test
    void badHmacSignature(CapturedOutput output) throws Exception {
        createWorkflow(webhookSecret, targetUrl);

        HttpResponse<String> response = send(post("/hooks/" + token, "{\"note\":\"" + payloadValue + "\"}")
                .header("X-Hub-Signature-256", "sha256=" + signature));

        assertThat(response.statusCode()).isEqualTo(401);
        assertNoMarkerAnywhere(output);
    }

    @Test
    void rateLimited(CapturedOutput output) throws Exception {
        createWorkflow(null, targetUrl);

        // Invalid JSON still uses a rate-limit token but makes no network call. Capacity is 60.
        int status = 0;
        for (int i = 0; i < 120 && status != 429; i++) {
            status = send(post("/hooks/" + token, "not json " + payloadValue)).statusCode();
        }

        assertThat(status).isEqualTo(429);
        assertNoMarkerAnywhere(output);
    }

    @Test
    void ssrfBlockedDelivery(CapturedOutput output) throws Exception {
        Workflow workflow = createWorkflow(null, targetUrl);

        HttpResponse<String> response = send(post("/hooks/" + token, "{\"note\":\"" + payloadValue + "\"}"));

        assertThat(response.statusCode()).isEqualTo(502);
        assertThat(response.body()).isEqualTo("Webhook delivery failed");
        List<ExecutionLog> rows = executionLogRepository.findAll().stream()
                .filter(row -> row.getWorkflow().getId().equals(workflow.getId()))
                .toList();
        assertThat(rows).singleElement().satisfies(row -> {
            assertThat(row.getErrorMessage()).isEqualTo("SSRF_BLOCKED");
            markers.forEach(marker -> assertThat(row.getErrorMessage()).doesNotContain(marker));
        });
        assertNoMarkerAnywhere(output);
    }

    @Test
    void malformedJsonOnHooks(CapturedOutput output) throws Exception {
        createWorkflow(null, targetUrl);

        HttpResponse<String> response = send(post("/hooks/" + token, "{\"note\":\"" + payloadValue));

        assertThat(response.statusCode()).isEqualTo(400);
        assertNoMarkerAnywhere(output);
    }

    @Test
    void malformedJsonOnApiRegister(CapturedOutput output) throws Exception {
        // Unterminated string: Jackson's parse error message would quote this fragment.
        HttpResponse<String> response = send(post("/api/auth/register",
                "{\"email\":\"" + email + "\",\"password\":\"" + password));

        assertThat(response.statusCode()).isEqualTo(400);
        assertNoMarkerAnywhere(output);
    }

    @Test
    void badJwts(CapturedOutput output) throws Exception {
        // 1. Not a JWT at all. 2. A well-formed JWT signed with the wrong key, marker inside a claim.
        SecretKeySpec wrongKey = new SecretKeySpec(("wrong-key-" + hex() + hex()).getBytes(StandardCharsets.UTF_8),
                "HmacSHA256");
        String forged = NimbusJwtEncoder.withSecretKey(wrongKey).algorithm(MacAlgorithm.HS256).build()
                .encode(JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(),
                        JwtClaimsSet.builder().subject(jwtSubject).expiresAt(Instant.now().plusSeconds(600)).build()))
                .getTokenValue();
        markers.add(forged);

        for (String jwt : List.of(garbageJwt, forged)) {
            HttpResponse<String> response = send(get("/api/workflows").header("Authorization", "Bearer " + jwt));
            assertThat(response.statusCode()).isEqualTo(401);
        }
        assertNoMarkerAnywhere(output);
    }

    @Test
    void badApiKey(CapturedOutput output) throws Exception {
        HttpResponse<String> response = send(get("/api/workflows").header("X-API-Key", apiKey));

        assertThat(response.statusCode()).isEqualTo(401);
        assertNoMarkerAnywhere(output);
    }

    @Test
    void wrongMethodOnHookGoesThroughErrorPageWithoutPath(CapturedOutput output) throws Exception {
        // 405 is answered by Spring Boot's /error JSON, which echoed "path" before include-path: never.
        HttpResponse<String> response = send(get("/hooks/" + token));

        assertThat(response.statusCode()).isEqualTo(405);
        assertThat(response.body()).doesNotContain("\"path\"");
        assertNoMarkerAnywhere(output);
    }

    @Test
    void invalidCharacterInPathIsNotLoggedByTomcat(CapturedOutput output) throws Exception {
        // The JDK HttpClient refuses "{" in a URI, so send the raw request over a socket.
        try (Socket socket = new Socket("localhost", port)) {
            OutputStream out = socket.getOutputStream();
            out.write(("POST /hooks/" + token + "{x} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            String raw = new String(in.readAllBytes(), StandardCharsets.US_ASCII);
            responses.add(raw);
            assertThat(raw).startsWith("HTTP/1.1 400");
        }

        // Tomcat logs only the FIRST such error per processor at INFO (later ones at DEBUG), so the
        // absence of the marker alone could be luck of ordering. The level check makes it certain.
        assertThat(LogManager.getLogger("org.apache.coyote.http11.Http11Processor").isInfoEnabled()).isFalse();
        assertNoMarkerAnywhere(output);
    }

    @Test
    void duplicateEmailRaceKeepsTheEmailOutOfHibernatesLog(CapturedOutput output) throws Exception {
        userIds.add(userRepository.saveAndFlush(User.builder().email(email).build()).getId()); // the "other" request won
        doReturn(false).when(userRepository).existsByEmail(anyString());                        // our check lost the race

        HttpResponse<String> response = send(post("/api/auth/register",
                "{\"email\":\"" + email + "\",\"password\":\"" + password + "\",\"turnstileToken\":\""
                        + TestTurnstile.DUMMY_TOKEN + "\"}"));

        assertThat(response.statusCode()).isEqualTo(409);
        // Hibernate's WARN line is still written (org.hibernate stays at WARN)...
        assertThat(output.getAll()).contains("users_email_key");
        // ...but without pgjdbc's "Detail: Key (email)=(...)" part (logServerErrorDetail=false).
        assertThat(output.getAll()).doesNotContain("Detail:");
        // The losing request must not send a verification email. Checked here and not in
        // RegisterRaceIntegrationTest: that one is @Transactional, so nothing there ever commits and an
        // after-commit email could never be sent anyway.
        assertThat(fakeEmailSender.sentTo(email)).isEmpty();
        assertNoMarkerAnywhere(output);
    }

    @Test
    void registerAndVerifyEmail(CapturedOutput output) throws Exception {
        HttpResponse<String> registered = send(post("/api/auth/register",
                "{\"email\":\"" + email + "\",\"password\":\"" + password + "\",\"turnstileToken\":\""
                        + TestTurnstile.DUMMY_TOKEN + "\"}"));
        assertThat(registered.statusCode()).isEqualTo(201);
        assertThat(registered.body()).doesNotContain(password);
        // The 201 body contains the caller's own email on purpose, so leave it out of the marker check.
        responses.clear();

        String mailBody = fakeEmailSender.sentTo(email).getFirst().body();
        String emailToken = mailBody.replaceAll("(?s).*token=([A-Za-z0-9_-]+).*", "$1");
        assertThat(emailToken).hasSize(43);
        markers.add(emailToken);
        markers.add(ApiKeys.hash(emailToken));

        String json = "{\"token\":\"" + emailToken + "\"}";
        assertThat(send(post("/api/auth/verify-email", json)).statusCode()).isEqualTo(204);
        assertThat(send(post("/api/auth/verify-email", json)).statusCode()).isEqualTo(400);
        // Malformed JSON: Jackson's error message would quote the token.
        assertThat(send(post("/api/auth/verify-email", "{\"token\":\"" + emailToken)).statusCode()).isEqualTo(400);
        assertNoMarkerAnywhere(output);
    }
}
