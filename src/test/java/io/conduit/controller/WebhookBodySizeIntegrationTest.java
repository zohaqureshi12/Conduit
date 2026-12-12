package io.conduit.controller;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.TestPropertySource;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

// Needs the Docker Postgres from docker-compose.yaml (port 5433).
//
// Uses a real server (RANDOM_PORT) and a real HTTP client instead of MockMvc, because
// MockMvc always sends a Content-Length. The chunked test sends none, so the filter's
// up-front check is skipped and the 413 must come from reading the body into the
// controller's byte[] parameter.
//
// The server runs on other threads, so @Transactional rollback would not apply:
// rows are created and deleted by hand (deleting the user cascades to workflow and logs).
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestPropertySource(properties = "conduit.ingest.max-body-bytes=1024")
class WebhookBodySizeIntegrationTest {

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcTemplate jdbc;

    private final HttpClient client = HttpClient.newHttpClient();

    private long userId;
    private long workflowId;
    private String token;

    @BeforeEach
    void createWorkflow() {
        token = "test-" + UUID.randomUUID();
        userId = jdbc.queryForObject(
                "INSERT INTO users (email) VALUES (?) RETURNING id",
                Long.class, "size-" + UUID.randomUUID() + "@example.test");
        // 127.0.0.1 target: if the size cap ever failed, the request would hit the
        // SSRF guard and write a log row, which the assertions would catch.
        workflowId = jdbc.queryForObject(
                "INSERT INTO workflows (user_id, name, endpoint_token, target_url) "
                        + "VALUES (?, 'size test', ?, 'http://127.0.0.1/hook') RETURNING id",
                Long.class, userId, token);
    }

    @AfterEach
    void cleanUp() {
        jdbc.update("DELETE FROM users WHERE id = ?", userId);
    }

    // Valid JSON, about 4 KB: over the 1024-byte test limit.
    private static byte[] oversizedBody() {
        return ("{\"msg\":\"" + "a".repeat(4096) + "\"}").getBytes(StandardCharsets.UTF_8);
    }

    private long logRows() {
        return jdbc.queryForObject(
                "SELECT COUNT(*) FROM execution_logs WHERE workflow_id = ?", Long.class, workflowId);
    }

    private HttpRequest.Builder request() {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/hooks/" + token))
                .header("Content-Type", "application/json");
    }

    @Test
    void declaredContentLengthOverLimitReturns413() throws Exception {
        HttpRequest req = request()
                .POST(HttpRequest.BodyPublishers.ofByteArray(oversizedBody()))
                .build();

        HttpResponse<String> res = client.send(req, HttpResponse.BodyHandlers.ofString());

        assertEquals(413, res.statusCode());
        assertEquals("Body too large", res.body());
        assertEquals(0, logRows());
    }

    @Test
    void chunkedBodyOverLimitReturns413() throws Exception {
        // ofInputStream has unknown length, so the client sends Transfer-Encoding: chunked.
        byte[] body = oversizedBody();
        HttpRequest req = request()
                .POST(HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(body)))
                .build();

        HttpResponse<String> res = client.send(req, HttpResponse.BodyHandlers.ofString());

        assertEquals(413, res.statusCode());
        assertEquals("Body too large", res.body());
        assertTrue(res.headers().firstValue("Content-Type").orElse("").startsWith("text/plain"));
        assertEquals(0, logRows());
    }
}

