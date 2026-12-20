package io.conduit.controller;

import io.conduit.logging.RequestIdFilter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.boot.test.web.server.LocalServerPort;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

// Health probes and the management server, on a real server with the real database.
// RANDOM_PORT: Boot also moves management.server.port (8081 in application.yaml) to a random
// free port, because it differs from server.port; @LocalManagementPort tells us which one.
// So this never clashes with a dev server on 8080/8081. Needs the Docker Postgres (port 5433).
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class HealthEndpointIntegrationTest {

    private static final String UUID_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

    @LocalServerPort
    private int port;
    @LocalManagementPort
    private int managementPort;
    @Autowired
    private ObjectMapper objectMapper;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<String> get(String url) throws IOException, InterruptedException {
        return http.send(HttpRequest.newBuilder(URI.create(url)).GET().build(), HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> getMain(String path) throws IOException, InterruptedException {
        return get("http://localhost:" + port + path);
    }

    private HttpResponse<String> getManagement(String path) throws IOException, InterruptedException {
        // The management server is bound to 127.0.0.1 only.
        return get("http://127.0.0.1:" + managementPort + path);
    }

    private void assertStatusOnly(HttpResponse<String> response, int httpStatus, String status) {
        assertThat(response.statusCode()).isEqualTo(httpStatus);
        // Exactly {"status":"..."}: no "components", no "details", nothing else.
        assertThat(objectMapper.readTree(response.body()))
                .isEqualTo(objectMapper.createObjectNode().put("status", status));
        assertThat(response.headers().allValues(RequestIdFilter.HEADER)).singleElement()
                .satisfies(id -> assertThat(id).matches(UUID_PATTERN));
    }

    @Test
    void managementPortIsSeparate() {
        assertThat(managementPort).isPositive().isNotEqualTo(port).isNotEqualTo(8081);
    }

    @Test
    void livezOnMainPortIsUpWithStatusOnly() throws Exception {
        assertStatusOnly(getMain("/livez"), 200, "UP");
    }

    @Test
    void readyzOnMainPortIsUpWithStatusOnly() throws Exception {
        assertStatusOnly(getMain("/readyz"), 200, "UP");
    }

    @Test
    void probesAreGetOnly() throws Exception {
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/livez"))
                .POST(HttpRequest.BodyPublishers.noBody()).build(), HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void actuatorEndpointsReturnNoDataOnMainPort() throws Exception {
        for (String path : new String[] {"/actuator/health", "/actuator/env", "/actuator", "/actuator/health/readiness",
                "/actuator/metrics", "/actuator/metrics/http.server.requests"}) {
            HttpResponse<String> response = getMain(path);
            assertThat(response.statusCode()).as(path).isIn(401, 404);
            assertThat(response.body()).as(path)
                    .doesNotContain("\"status\":\"UP\"")
                    .doesNotContain("components")
                    .doesNotContain("propertySources")
                    .doesNotContain("\"names\"")
                    .doesNotContain("conduit.");
        }
    }

    @Test
    void managementHealthShowsTheDbComponent() throws Exception {
        HttpResponse<String> response = getManagement("/actuator/health");

        assertThat(response.statusCode()).isEqualTo(200);
        JsonNode body = objectMapper.readTree(response.body());
        assertThat(body.path("status").asString()).isEqualTo("UP");
        assertThat(body.path("components").path("db").path("status").asString()).isEqualTo("UP");
        assertThat(body.path("components").path("db").path("details").isObject()).isTrue();
        // management.health.mail.enabled=false: an SMTP outage must never turn health DOWN.
        // (Tests point at a closed SMTP port, so a mail check here would also make the status DOWN.)
        assertThat(body.path("components").has("mail")).isFalse();
    }

    @Test
    void managementPortExposesOnlyHealthAndMetrics() throws Exception {
        assertThat(getManagement("/actuator/env").statusCode()).isNotEqualTo(200);
        assertThat(getManagement("/actuator/beans").statusCode()).isNotEqualTo(200);
    }
}
