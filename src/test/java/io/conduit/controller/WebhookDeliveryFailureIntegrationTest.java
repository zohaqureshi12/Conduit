package io.conduit.controller;

import io.conduit.entity.ExecutionLog;
import io.conduit.entity.User;
import io.conduit.entity.Workflow;
import io.conduit.repository.ExecutionLogRepository;
import io.conduit.repository.WorkflowRepository;
import io.conduit.template.DestinationFormatter;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Needs the Docker Postgres from docker-compose.yaml (port 5433).
// The formatter is replaced by a Mockito mock that throws, to prove an unexpected
// exception ends as DLQ_FAILED + generic 502, never a 500 with exception details.
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class WebhookDeliveryFailureIntegrationTest {

    private static final String LEAKY_MESSAGE = "internal detail that must not leak";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private WorkflowRepository workflowRepository;

    @Autowired
    private ExecutionLogRepository executionLogRepository;

    @Autowired
    private EntityManager entityManager;

    @MockitoBean
    private DestinationFormatter destinationFormatter;

    @Test
    void formatterExceptionReturnsGeneric502AndSavesDlqFailed() throws Exception {
        when(destinationFormatter.format(any(), any()))
                .thenThrow(new IllegalStateException(LEAKY_MESSAGE));

        String token = "test-" + UUID.randomUUID();
        User user = User.builder().email("fail-" + UUID.randomUUID() + "@example.test").build();
        entityManager.persist(user);
        Workflow workflow = workflowRepository.save(Workflow.builder()
                .user(user)
                .name("failure test")
                .endpointToken(token)
                // A public IP literal: passes the SSRF check with no DNS lookup.
                // The formatter throws before any network call is made.
                .targetUrl("https://1.1.1.1/hook")
                .build());

        mockMvc.perform(post("/hooks/" + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"msg\":\"hello\"}"))
                .andExpect(status().isBadGateway())
                .andExpect(content().string(allOf(
                        startsWith("Webhook delivery failed (execution "),
                        not(containsString(LEAKY_MESSAGE)),
                        not(containsString("Exception")),
                        not(containsString("\tat ")))));

        List<ExecutionLog> rows = executionLogRepository.findAll().stream()
                .filter(row -> row.getWorkflow().getId().equals(workflow.getId()))
                .toList();
        assertEquals(1, rows.size());
        assertEquals("DLQ_FAILED", rows.get(0).getStatus());
        assertEquals("Delivery failed: IllegalStateException", rows.get(0).getErrorMessage());
    }
}
