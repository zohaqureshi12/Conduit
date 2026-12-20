package io.conduit.controller;

import io.conduit.entity.ExecutionLog;
import io.conduit.entity.User;
import io.conduit.entity.Workflow;
import io.conduit.logging.RequestIdFilter;
import io.conduit.repository.WorkflowRepository;
import jakarta.persistence.EntityManager;
import jakarta.servlet.DispatcherType;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.web.servlet.AbstractFilterRegistrationBean;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.core.Ordered;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

// X-Request-Id must be on every response, including the ones rejected before the controller.
// Needs the Docker Postgres (port 5433). @Transactional rolls back users, workflows and rows.
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class RequestIdIntegrationTest {

    private static final String UUID_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";
    private static final String JSON = "{\"msg\":\"hello\"}";

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private WorkflowRepository workflowRepository;
    @Autowired
    private EntityManager entityManager;
    @Autowired
    private ApplicationContext context;

    // Loopback target: a request that gets through is stopped by the SSRF guard at delivery
    // (502 + one DLQ_FAILED row), so no real network call is made.
    private Workflow createWorkflow(boolean active, String webhookSecret) {
        User user = User.builder().email("reqid-" + UUID.randomUUID() + "@example.test").build();
        entityManager.persist(user);
        return workflowRepository.save(Workflow.builder()
                .user(user)
                .name("request id test")
                .endpointToken("test-" + UUID.randomUUID())
                .webhookSecret(webhookSecret)
                .isActive(active)
                .targetUrl("http://127.0.0.1/hook")
                .build());
    }

    private MockHttpServletResponse postHook(String token, String body) throws Exception {
        return mockMvc.perform(post("/hooks/" + token).contentType(MediaType.APPLICATION_JSON).content(body))
                .andReturn().getResponse();
    }

    private static String requestId(MockHttpServletResponse response) {
        assertThat(response.getHeaders(RequestIdFilter.HEADER)).hasSize(1);
        String id = response.getHeader(RequestIdFilter.HEADER);
        assertThat(id).matches(UUID_PATTERN);
        return id;
    }

    @Test
    void unknownAndInactiveTokensGiveIdentical404sBothWithRequestId() throws Exception {
        Workflow inactive = createWorkflow(false, null);

        MockHttpServletResponse unknown = postHook("no-such-token-" + UUID.randomUUID(), JSON);
        MockHttpServletResponse disabled = postHook(inactive.getEndpointToken(), JSON);

        assertThat(unknown.getStatus()).isEqualTo(404);
        assertThat(disabled.getStatus()).isEqualTo(404);
        assertThat(disabled.getContentAsString()).isEqualTo(unknown.getContentAsString());
        assertThat(requestId(unknown)).isNotEqualTo(requestId(disabled)); // one id per request
    }

    @Test
    void bodyTooLargeGives413WithRequestId() throws Exception {
        // One byte over conduit.ingest.max-body-bytes (1048576). BodySizeLimitFilter calls
        // response.reset(), which must not remove the header.
        MockHttpServletResponse response = postHook("any-token", "x".repeat(1_048_577));

        assertThat(response.getStatus()).isEqualTo(413);
        requestId(response);
    }

    @Test
    void rateLimitedGives429WithRequestId() throws Exception {
        Workflow workflow = createWorkflow(true, null);

        // Invalid JSON still uses a rate-limit token but writes no row and makes no network call.
        MockHttpServletResponse response = null;
        for (int i = 0; i < 120; i++) {
            response = postHook(workflow.getEndpointToken(), "not json");
            if (response.getStatus() == 429) {
                break;
            }
        }

        assertThat(response.getStatus()).isEqualTo(429);
        requestId(response);
    }

    @Test
    void badSignatureGives401WithRequestId() throws Exception {
        Workflow workflow = createWorkflow(true, "secret-" + UUID.randomUUID());

        MockHttpServletResponse response = postHook(workflow.getEndpointToken(), JSON); // no signature header

        assertThat(response.getStatus()).isEqualTo(401);
        requestId(response);
    }

    @Test
    void apiWithoutJwtGives401WithRequestId() throws Exception {
        MockHttpServletResponse response = mockMvc.perform(get("/api/workflows")).andReturn().getResponse();

        assertThat(response.getStatus()).isEqualTo(401);
        requestId(response);
    }

    @Test
    void savedExecutionUuidEqualsRequestIdHeader() throws Exception {
        Workflow workflow = createWorkflow(true, null);

        MockHttpServletResponse response = postHook(workflow.getEndpointToken(), JSON);

        assertThat(response.getStatus()).isEqualTo(502); // SSRF guard stopped delivery to 127.0.0.1
        String id = requestId(response);
        List<ExecutionLog> rows = entityManager
                .createQuery("select e from ExecutionLog e where e.workflow.id = :id", ExecutionLog.class)
                .setParameter("id", workflow.getId())
                .getResultList();
        assertThat(rows).singleElement().satisfies(row -> assertThat(row.getExecutionUuid()).isEqualTo(id));
        assertThat(response.getContentAsString()).isEqualTo("Webhook delivery failed"); // fixed text; the id is in the header
    }

    @Test
    void filterIsRegisteredBeforeSecurityAndForErrorDispatch() {
        var registrations = context.getBeansOfType(AbstractFilterRegistrationBean.class).values();

        AbstractFilterRegistrationBean<?> requestId = registrations.stream()
                .filter(r -> "requestIdFilter".equals(r.getFilterName()))
                .findFirst().orElseThrow();
        AbstractFilterRegistrationBean<?> security = registrations.stream()
                .filter(r -> "springSecurityFilterChain".equals(r.getFilterName()))
                .findFirst().orElseThrow();

        assertThat(requestId.getOrder()).isEqualTo(Ordered.HIGHEST_PRECEDENCE + 2);
        assertThat(requestId.getOrder()).isLessThan(security.getOrder());
        assertThat(requestId.determineDispatcherTypes()).contains(DispatcherType.REQUEST, DispatcherType.ERROR);
    }
}
