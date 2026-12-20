package io.conduit.metrics;

import io.conduit.logging.RequestIdFilter;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Meter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tag;
import io.micrometer.core.instrument.Timer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.filter.ServerHttpObservationFilter;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

// Metrics on a real server (RANDOM_PORT): Tomcat, the real filter chain and the management port.
// No @TestPropertySource on purpose: same configuration as HealthEndpointIntegrationTest, so the two
// share one cached Spring context. The 429 and 413 are reached with the default limits (capacity 60,
// 1 MiB), like LogLeakIntegrationTest does.
// The registry lives as long as the cached context, so every check compares before/after counts.
// Needs the Docker Postgres (port 5433). Rows are deleted by hand (server threads, no rollback).
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class MetricsIntegrationTest {

    private static final String HTTP_REQUESTS = "http.server.requests";
    private static final int DEFAULT_MAX_BODY_BYTES = 1_048_576;

    @LocalServerPort
    private int port;
    @LocalManagementPort
    private int managementPort;
    @Autowired
    private MeterRegistry registry;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private ApplicationContext context;

    private final HttpClient http = HttpClient.newHttpClient();
    private final List<Long> userIds = new ArrayList<>();
    // Every token used here. None may ever show up in a meter name or tag.
    private final List<String> tokens = new ArrayList<>();

    @AfterEach
    void cleanUp() {
        userIds.forEach(id -> jdbc.update("DELETE FROM users WHERE id = ?", id));
    }

    // ---- helpers -------------------------------------------------------------------------------

    private static String hex() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    private String newToken() {
        String token = "metrics" + hex();
        tokens.add(token);
        return token;
    }

    // Loopback target: the SSRF guard blocks it, so no request ever leaves the machine.
    private String createWorkflow() {
        String token = newToken();
        long userId = jdbc.queryForObject("INSERT INTO users (email) VALUES (?) RETURNING id",
                Long.class, "metrics-" + hex() + "@example.test");
        userIds.add(userId);
        jdbc.update("INSERT INTO workflows (user_id, name, endpoint_token, target_url, target_type) "
                + "VALUES (?, 'metrics test', ?, 'http://127.0.0.1/hook', 'GENERIC')", userId, token);
        return token;
    }

    private HttpResponse<String> send(HttpRequest request) throws IOException, InterruptedException {
        return http.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpRequest postHook(String path, byte[] body) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build();
    }

    private HttpRequest postHook(String path, String body) {
        return postHook(path, body.getBytes());
    }

    // Sends requests until the first 429 (capacity is 60). Invalid JSON costs a token but makes no call.
    private void exhaustRateLimit(String token) throws Exception {
        int status = 0;
        for (int i = 0; i < 200 && status != 429; i++) {
            status = send(postHook("/hooks/" + token, "not json")).statusCode();
        }
        assertThat(status).isEqualTo(429);
    }

    private double counter(String name, String... tags) {
        Counter counter = registry.find(name).tags(tags).counter();
        return counter == null ? 0 : counter.count();
    }

    private long timerCount(String name) {
        return registry.find(name).timers().stream().mapToLong(Timer::count).sum();
    }

    private Map<Meter.Id, Long> httpRequestCounts() {
        Map<Meter.Id, Long> counts = new HashMap<>();
        registry.find(HTTP_REQUESTS).timers().forEach(t -> counts.put(t.getId(), t.count()));
        return counts;
    }

    // The uri tag values whose POST timer with this status went up since "before".
    // The server stops the timer after the response may already have reached us, so poll briefly.
    private Set<String> urisRecordedSince(Map<Meter.Id, Long> before, int status) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 2000;
        Set<String> uris = Set.of();
        while (uris.isEmpty() && System.currentTimeMillis() < deadline) {
            uris = registry.find(HTTP_REQUESTS).tag("method", "POST").tag("status", String.valueOf(status))
                    .timers().stream()
                    .filter(t -> t.count() > before.getOrDefault(t.getId(), 0L))
                    .map(t -> t.getId().getTag("uri"))
                    .collect(Collectors.toSet());
            if (uris.isEmpty()) {
                Thread.sleep(20);
            }
        }
        return uris;
    }

    private void assertNoTokenInAnyMeter() {
        for (Meter meter : registry.getMeters()) {
            Meter.Id id = meter.getId();
            for (String token : tokens) {
                assertThat(id.getName()).doesNotContain(token);
                for (Tag tag : id.getTags()) {
                    assertThat(tag.getKey()).as(id.toString()).doesNotContain(token);
                    assertThat(tag.getValue()).as(id.toString()).doesNotContain(token);
                }
            }
        }
    }

    // ---- Conduit's own meters --------------------------------------------------------------------

    @Test
    void ssrfBlockedDeliveryIsCountedButNotTimed() throws Exception {
        String token = createWorkflow();
        double failuresBefore = counter("conduit.delivery.failures", "category", "SSRF_BLOCKED", "target_type", "GENERIC");
        long latencyBefore = timerCount("conduit.delivery.latency");

        HttpResponse<String> response = send(postHook("/hooks/" + token, "{\"a\":1}"));

        assertThat(response.statusCode()).isEqualTo(502);
        assertThat(counter("conduit.delivery.failures", "category", "SSRF_BLOCKED", "target_type", "GENERIC"))
                .isEqualTo(failuresBefore + 1);
        // No HTTP call was made, so there is nothing to time.
        assertThat(timerCount("conduit.delivery.latency")).isEqualTo(latencyBefore);
        assertNoTokenInAnyMeter();
    }

    @Test
    void rateLimitRejectionIsCounted() throws Exception {
        String token = createWorkflow();
        double before = counter("conduit.ratelimit.rejections", "source", "WEBHOOK");

        exhaustRateLimit(token); // stops at the first 429

        assertThat(counter("conduit.ratelimit.rejections", "source", "WEBHOOK")).isEqualTo(before + 1);
        assertNoTokenInAnyMeter();
    }

    // ---- http.server.requests: status and uri tags -----------------------------------------------

    @Test
    void unknownTokenIs404WithTheRoutePatternAsUri() throws Exception {
        Map<Meter.Id, Long> before = httpRequestCounts();

        assertThat(send(postHook("/hooks/" + newToken(), "{\"a\":1}")).statusCode()).isEqualTo(404);

        assertThat(urisRecordedSince(before, 404)).containsExactly("/hooks/{endpointToken}");
        assertNoTokenInAnyMeter();
    }

    @Test
    void bodyTooLargeRejectedByTheFilterIs413WithUnknownUri() throws Exception {
        String token = createWorkflow();
        Map<Meter.Id, Long> before = httpRequestCounts();

        // Content-Length over the limit: BodySizeLimitFilter answers before the DispatcherServlet,
        // so no route pattern is ever set.
        byte[] body = new byte[DEFAULT_MAX_BODY_BYTES + 1];
        assertThat(send(postHook("/hooks/" + token, body)).statusCode()).isEqualTo(413);

        assertThat(urisRecordedSince(before, 413)).containsExactly("UNKNOWN");
        assertNoTokenInAnyMeter();
    }

    @Test
    void rateLimitedIs429WithTheRoutePatternAsUri() throws Exception {
        String token = createWorkflow();
        Map<Meter.Id, Long> before = httpRequestCounts();

        exhaustRateLimit(token);

        assertThat(urisRecordedSince(before, 429)).containsExactly("/hooks/{endpointToken}");
        assertNoTokenInAnyMeter();
    }

    @Test
    void unmappedPathUnderHooksIs404WithoutThePathInTheUri() throws Exception {
        Map<Meter.Id, Long> before = httpRequestCounts();

        // A token-like segment in a path no controller maps: it must not become a tag either.
        assertThat(send(postHook("/hooks/" + newToken() + "/extra", "{\"a\":1}")).statusCode()).isEqualTo(404);

        assertThat(urisRecordedSince(before, 404)).containsExactly("/**");
        assertNoTokenInAnyMeter();
    }

    // ---- where the metrics can be read -----------------------------------------------------------

    @Test
    void metricsEndpointOnMainPortIs401WithNoData() throws Exception {
        for (String path : List.of("/actuator/metrics", "/actuator/metrics/conduit.delivery.failures")) {
            HttpResponse<String> response = send(HttpRequest.newBuilder(
                    URI.create("http://localhost:" + port + path)).GET().build());

            assertThat(response.statusCode()).as(path).isEqualTo(401);
            assertThat(response.body()).as(path).doesNotContain("names").doesNotContain("conduit.");
        }
    }

    @Test
    void metricsEndpointOnManagementPortListsConduitMeters() throws Exception {
        send(postHook("/hooks/" + createWorkflow(), "{\"a\":1}")); // makes sure a failure counter exists

        HttpResponse<String> response = send(HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + managementPort + "/actuator/metrics")).GET().build());

        assertThat(response.statusCode()).isEqualTo(200);
        List<String> names = new ArrayList<>();
        objectMapper.readTree(response.body()).path("names").forEach(n -> names.add(n.asString()));
        assertThat(names).contains("conduit.delivery.failures", "conduit.ratelimit.rejections", HTTP_REQUESTS);
    }

    @Test
    void managementPortShowsFailureCountsByCategory() throws Exception {
        send(postHook("/hooks/" + createWorkflow(), "{\"a\":1}"));

        HttpResponse<String> response = send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + managementPort
                + "/actuator/metrics/conduit.delivery.failures?tag=category:SSRF_BLOCKED")).GET().build());

        assertThat(response.statusCode()).isEqualTo(200);
        JsonNode count = objectMapper.readTree(response.body()).path("measurements").path(0).path("value");
        assertThat(count.asDouble()).isGreaterThanOrEqualTo(1.0);
    }

    // ---- filter order ----------------------------------------------------------------------------

    @Test
    void observationFilterRunsBeforeRequestIdFilterWithDistinctOrders() {
        var registrations = context.getBeansOfType(FilterRegistrationBean.class).values();
        FilterRegistrationBean<?> observation = registrations.stream()
                .filter(r -> r.getFilter() instanceof ServerHttpObservationFilter).findFirst().orElseThrow();
        FilterRegistrationBean<?> requestId = registrations.stream()
                .filter(r -> r.getFilter() instanceof RequestIdFilter).findFirst().orElseThrow();

        assertThat(observation.getOrder()).isLessThan(requestId.getOrder());
    }
}
