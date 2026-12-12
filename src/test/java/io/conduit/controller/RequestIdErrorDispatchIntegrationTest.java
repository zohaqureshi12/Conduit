package io.conduit.controller;

import io.conduit.logging.RequestIdFilter;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

// MockMvc never performs Tomcat's /error pass, so this one runs a real server.
// Needs the Docker Postgres (port 5433). Writes nothing to the database.
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RequestIdErrorDispatchIntegrationTest {

    @LocalServerPort
    private int port;

    @Test
    void errorPassKeepsExactlyOneRequestId() throws Exception {
        // /hooks/{token} only accepts POST. Spring answers GET with sendError(405), and Tomcat then
        // forwards the request to /error: a second pass through the filters for the same request.
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/hooks/any-token"))
                .header(RequestIdFilter.HEADER, "attacker-chosen-id")
                .GET()
                .build();

        HttpResponse<String> response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(405);
        // Boot's JSON error body proves the response really came from the /error pass.
        assertThat(response.body()).contains("\"status\":405");
        assertThat(response.headers().allValues(RequestIdFilter.HEADER))
                .singleElement()
                .satisfies(id -> assertThat(id)
                        .matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
                        .isNotEqualTo("attacker-chosen-id"));
    }
}
