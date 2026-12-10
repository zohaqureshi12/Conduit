package io.conduit.controller;

import io.conduit.entity.User;
import io.conduit.entity.Workflow;
import io.conduit.repository.ExecutionLogRepository;
import io.conduit.repository.WorkflowRepository;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Needs the Docker Postgres from docker-compose.yaml (port 5433), like ConduitApplicationTests.
// @Transactional rolls back the user, workflow and any rows after the test.
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
@TestPropertySource(properties = {
        "conduit.rate-limit.capacity=2",
        "conduit.rate-limit.refill-per-second=1"
})
class WebhookRateLimitIntegrationTest {

    // Time never moves, so no tokens refill while the test runs.
    @TestConfiguration
    static class FixedClockConfig {
        @Bean
        @Primary
        Clock fixedTestClock() {
            return Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);
        }
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private WorkflowRepository workflowRepository;

    @Autowired
    private ExecutionLogRepository executionLogRepository;

    @Autowired
    private EntityManager entityManager;

    @Test
    void returns429WithRetryAfterAndWritesNoExecutionLog() throws Exception {
        String token = "test-" + UUID.randomUUID();
        User user = User.builder().email("ratelimit-" + UUID.randomUUID() + "@example.test").build();
        entityManager.persist(user);
        workflowRepository.save(Workflow.builder()
                .user(user)
                .name("rate limit test")
                .endpointToken(token)
                .targetUrl("https://example.com/hook")
                .build());

        long logsBefore = executionLogRepository.count();

        // Invalid JSON still uses a token (rate limit runs before the JSON check),
        // and a 400 writes no row and makes no network call.
        for (int i = 0; i < 2; i++) {
            mockMvc.perform(post("/hooks/" + token)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("not json"))
                    .andExpect(status().isBadRequest());
        }

        mockMvc.perform(post("/hooks/" + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"msg\":\"hello\"}"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "1"))
                .andExpect(content().string("Too many requests"));

        assertEquals(logsBefore, executionLogRepository.count());
    }
}
