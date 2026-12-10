package io.conduit.controller;

import io.conduit.entity.User;
import io.conduit.entity.Workflow;
import io.conduit.repository.ExecutionLogRepository;
import io.conduit.repository.WorkflowRepository;
import io.conduit.security.HmacVerifier;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.UUID;

import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Needs the Docker Postgres from docker-compose.yaml (port 5433).
// @Transactional rolls back the user, workflow and any log rows after each test.
//
// Target URL is 127.0.0.1 on purpose: a request that gets past the HMAC and JSON checks
// is then stopped by the SSRF guard (generic 502 + one DLQ_FAILED row). That proves it was
// accepted, without making a real network call.
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class WebhookHmacIntegrationTest {

    private static final String SECRET = "test-secret-" + UUID.randomUUID();
    private static final String BODY = "{\"msg\":\"hello\"}";
    private static final String DELIVERY_FAILED_PREFIX = "Webhook delivery failed (execution ";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private WorkflowRepository workflowRepository;

    @Autowired
    private ExecutionLogRepository executionLogRepository;

    @Autowired
    private EntityManager entityManager;

    private String createWorkflow(String webhookSecret) {
        String token = "test-" + UUID.randomUUID();
        User user = User.builder().email("hmac-" + UUID.randomUUID() + "@example.test").build();
        entityManager.persist(user);
        workflowRepository.save(Workflow.builder()
                .user(user)
                .name("hmac test")
                .endpointToken(token)
                .webhookSecret(webhookSecret)
                .targetUrl("http://127.0.0.1/hook")
                .build());
        return token;
    }

    private static String sign(String secret, String body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return "sha256=" + HexFormat.of().formatHex(mac.doFinal(body.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void signedRequestPassesHmacCheck() throws Exception {
        String token = createWorkflow(SECRET);
        long logsBefore = executionLogRepository.count();

        mockMvc.perform(post("/hooks/" + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(HmacVerifier.HEADER_NAME, sign(SECRET, BODY))
                        .content(BODY))
                .andExpect(status().isBadGateway())
                .andExpect(content().string(startsWith(DELIVERY_FAILED_PREFIX)));

        assertEquals(logsBefore + 1, executionLogRepository.count());
    }

    @Test
    void badSignatureReturns401AndWritesNoLog() throws Exception {
        String token = createWorkflow(SECRET);
        long logsBefore = executionLogRepository.count();

        mockMvc.perform(post("/hooks/" + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .header(HmacVerifier.HEADER_NAME, sign("wrong-secret", BODY))
                        .content(BODY))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string("Invalid signature"));

        assertEquals(logsBefore, executionLogRepository.count());
    }

    @Test
    void missingSignatureReturns401AndWritesNoLog() throws Exception {
        String token = createWorkflow(SECRET);
        long logsBefore = executionLogRepository.count();

        mockMvc.perform(post("/hooks/" + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string("Invalid signature"));

        assertEquals(logsBefore, executionLogRepository.count());
    }

    @Test
    void workflowWithoutSecretAcceptsUnsignedRequest() throws Exception {
        String token = createWorkflow(null);
        long logsBefore = executionLogRepository.count();

        mockMvc.perform(post("/hooks/" + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(BODY))
                .andExpect(status().isBadGateway())
                .andExpect(content().string(startsWith(DELIVERY_FAILED_PREFIX)));

        assertEquals(logsBefore + 1, executionLogRepository.count());
    }
}
