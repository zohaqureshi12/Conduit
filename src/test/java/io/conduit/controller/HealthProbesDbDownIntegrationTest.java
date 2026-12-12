package io.conduit.controller;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

// Readiness must go DOWN when the database check fails, while liveness stays UP.
// The database itself stays up (the app still needs it to start): only the health check is replaced.
// Boot creates its own db check only if no bean named "dbHealthIndicator" exists
// (@ConditionalOnMissingBean in DataSourceHealthContributorAutoConfiguration), so the stub below
// takes its place and its "db" id. A stub, not a Mockito mock: a mock would return null health.
// Own Spring context and random ports (main and management), like HealthEndpointIntegrationTest.
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class HealthProbesDbDownIntegrationTest {

    @TestConfiguration
    static class DbDownConfig {
        @Bean
        HealthIndicator dbHealthIndicator() {
            return () -> Health.down().build();
        }
    }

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

    @Test
    void readinessIsDownWithStatusOnly() throws Exception {
        HttpResponse<String> response = get("http://localhost:" + port + "/readyz");

        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(objectMapper.readTree(response.body()))
                .isEqualTo(objectMapper.createObjectNode().put("status", "DOWN"));
    }

    @Test
    void livenessStaysUp() throws Exception {
        HttpResponse<String> response = get("http://localhost:" + port + "/livez");

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(objectMapper.readTree(response.body()))
                .isEqualTo(objectMapper.createObjectNode().put("status", "UP"));
    }

    @Test
    void managementHealthShowsDbDown() throws Exception {
        HttpResponse<String> response = get("http://127.0.0.1:" + managementPort + "/actuator/health");

        assertThat(response.statusCode()).isEqualTo(503);
        assertThat(objectMapper.readTree(response.body()).path("components").path("db").path("status").asString())
                .isEqualTo("DOWN");
    }
}
