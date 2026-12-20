package io.conduit.controller;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.conduit.entity.ExecutionLog;
import io.conduit.logging.RequestIdFilter;
import io.conduit.repository.ExecutionLogRepository;
import io.conduit.security.SsrfValidator;
import io.conduit.security.TurnstileVerifier;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;

// The message was delivered, but its execution row could not be saved (step 6.6).
// The sender must still get 200: a 5xx would make it retry and post the message twice.
// A real server, not MockMvc: a test-level @Transactional would wrap the request in a transaction
// that does not exist in production. So rows are deleted by hand (the user cascades to the rest).
// Needs the Docker Postgres (port 5433). Own Spring context, because of the two spies.
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
class WebhookLogSaveFailureIntegrationTest {

    private static final String EXCEPTION_MESSAGE = "LEAKMESSAGE from the database driver";

    private final String token = "savefail" + hex();
    private final String payloadMarker = "LEAKPAYLOAD" + hex();
    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    private int port;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private MeterRegistry registry;
    @MockitoSpyBean
    private ExecutionLogRepository executionLogRepository;
    // Test-only way past the SSRF guard: see allowOnlyTheFakeTarget().
    @MockitoSpyBean
    private SsrfValidator ssrfValidator;
    // Not used here. Same mock field as ErrorContractIntegrationTest, so the two share one Spring context.
    @MockitoBean
    private TurnstileVerifier turnstileVerifier;

    private FakeTarget target;
    private Long userId;
    private long workflowId;

    @BeforeEach
    void setUp() throws IOException {
        target = new FakeTarget();
        allowOnlyTheFakeTarget();
        userId = jdbc.queryForObject("INSERT INTO users (email) VALUES (?) RETURNING id",
                Long.class, "savefail-" + hex() + "@example.test");
        workflowId = jdbc.queryForObject(
                "INSERT INTO workflows (user_id, name, endpoint_token, target_url, target_type) "
                        + "VALUES (?, 'save failure test', ?, ?, 'GENERIC') RETURNING id",
                Long.class, userId, token, target.url());
    }

    @AfterEach
    void cleanUp() {
        target.stop();
        if (userId != null) {
            jdbc.update("DELETE FROM users WHERE id = ?", userId);
        }
    }

    // The stub matches this one exact URL. Any other argument runs the real validator, and Spring
    // resets the spy after each test.
    private void allowOnlyTheFakeTarget() {
        doReturn(true).when(ssrfValidator).isSafeUrl(target.url());
    }

    @Test
    void deliveredButSaveFailsStillReturns200(CapturedOutput output) throws Exception {
        doThrow(new DataAccessResourceFailureException(EXCEPTION_MESSAGE))
                .when(executionLogRepository).save(any(ExecutionLog.class));
        double saveFailuresBefore = saveFailures();
        long deliveredBefore = deliveredCount();

        HttpResponse<String> response = postHook("{\"note\":\"" + payloadMarker + "\"}");

        String requestId = assertDeliveredOnceWith200(response);
        assertThat(errorLine(output, requestId))
                .contains(" ERROR ")
                .endsWith("Execution log save failed. workflowId=" + workflowId
                        + " error=DataAccessResourceFailureException");
        assertThat(output.getAll()).doesNotContain(payloadMarker).doesNotContain(EXCEPTION_MESSAGE);
        // Known gap: delivered, but no trace of it in the database. The Phase 10 outbox will flip this.
        assertThat(rowsFor(requestId)).isZero();
        assertThat(saveFailures()).isEqualTo(saveFailuresBefore + 1);
        assertThat(deliveredCount()).isEqualTo(deliveredBefore + 1);
        // The override opened one port only: the guard still blocks the rest of loopback.
        assertThat(ssrfValidator.isSafeUrl(target.urlOnAnotherPort())).isFalse();
    }

    // No stub on save here: Postgres itself refuses the row, because jsonb cannot store the NUL
    // character although it is valid JSON. The spy above throws before the repository's transaction
    // starts, so only this test would notice if someone put @Transactional on processWebhook
    // (the caught exception would then end as UnexpectedRollbackException and a 500).
    @Test
    void nulCharacterInPayloadIsDeliveredButPostgresRejectsTheRow(CapturedOutput output) throws Exception {
        double saveFailuresBefore = saveFailures();
        long deliveredBefore = deliveredCount();

        HttpResponse<String> response = postHook("{\"note\":\"" + payloadMarker + "\",\"nul\":\"\\u0000\"}");

        String requestId = assertDeliveredOnceWith200(response);
        assertThat(errorLine(output, requestId))
                .contains(" ERROR ")
                .endsWith("Execution log save failed. workflowId=" + workflowId
                        + " error=DataIntegrityViolationException");
        assertThat(output.getAll()).doesNotContain(payloadMarker);
        assertThat(rowsFor(requestId)).isZero();
        assertThat(saveFailures()).isEqualTo(saveFailuresBefore + 1);
        assertThat(deliveredCount()).isEqualTo(deliveredBefore + 1);
    }

    // ---- helpers -------------------------------------------------------------------------------

    private static String hex() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    private HttpResponse<String> postHook(String json) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/hooks/" + token))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json))
                .build();
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    // Returns the request id that the response, the delivery and the log line must share.
    private String assertDeliveredOnceWith200(HttpResponse<String> response) {
        assertThat(response.statusCode()).isEqualTo(200);
        String requestId = response.headers().firstValue(RequestIdFilter.HEADER).orElseThrow();
        assertThat(target.requests()).singleElement().satisfies(request -> {
            assertThat(request.headers().getFirst("X-Conduit-Execution-Id")).isEqualTo(requestId);
            // Proves the marker really went through, so its absence from the log means something.
            assertThat(request.body()).contains(payloadMarker);
        });
        return requestId;
    }

    private static String errorLine(CapturedOutput output, String requestId) {
        List<String> lines = output.getAll().lines()
                .filter(line -> line.contains("Execution log save failed"))
                .filter(line -> line.contains("[" + requestId + "]"))
                .toList();
        assertThat(lines).hasSize(1);
        return lines.get(0);
    }

    private long rowsFor(String executionUuid) {
        return jdbc.queryForObject("SELECT COUNT(*) FROM execution_logs WHERE execution_uuid = ?",
                Long.class, executionUuid);
    }

    private double saveFailures() {
        return registry.get("conduit.executionlog.save.failures").counter().count();
    }

    // The timer is created by the first delivery, so it may not exist yet.
    private long deliveredCount() {
        return registry.find("conduit.delivery.latency").tag("outcome", "DELIVERED")
                .timers().stream().mapToLong(Timer::count).sum();
    }

    private record ReceivedRequest(Headers headers, String body) {
    }

    // A tiny real HTTP server (part of the JDK) that answers 200 and remembers every request.
    private static final class FakeTarget {

        private final HttpServer server;
        // Written by the server's thread, read by the test thread.
        private final List<ReceivedRequest> requests = new CopyOnWriteArrayList<>();

        FakeTarget() throws IOException {
            // Port 0: the operating system picks a free one.
            server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
            server.createContext("/", this::handle);
            server.start();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try (exchange) {
                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                requests.add(new ReceivedRequest(exchange.getRequestHeaders(), body));
                exchange.sendResponseHeaders(200, -1); // -1: no response body
            }
        }

        private int port() {
            return server.getAddress().getPort();
        }

        String url() {
            return "http://127.0.0.1:" + port() + "/hook";
        }

        String urlOnAnotherPort() {
            int other = port() == 65535 ? port() - 1 : port() + 1;
            return "http://127.0.0.1:" + other + "/hook";
        }

        List<ReceivedRequest> requests() {
            return requests;
        }

        void stop() {
            server.stop(0);
        }
    }
}
