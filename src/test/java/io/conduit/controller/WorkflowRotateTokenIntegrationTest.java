package io.conduit.controller;

import com.jayway.jsonpath.JsonPath;
import io.conduit.entity.User;
import io.conduit.entity.Workflow;
import io.conduit.repository.UserRepository;
import io.conduit.repository.WorkflowRepository;
import io.conduit.security.TokenIssuer;
import io.conduit.support.TestUsers;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Real JWTs from TokenIssuer. Needs the Docker Postgres (port 5433). @Transactional rolls back.
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class WorkflowRotateTokenIntegrationTest {

    private static final Map<String, Object> BODY =
            Map.of("name", "rotate test", "targetUrl", "https://1.1.1.1/x", "targetType", "GENERIC");

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private WorkflowRepository workflowRepository;
    @Autowired
    private TokenIssuer tokenIssuer;

    private String jwt;
    private long workflowId;
    private String oldToken;

    private String newUserJwt(String prefix) {
        User u = userRepository.saveAndFlush(
                User.builder().email(prefix + "-" + UUID.randomUUID() + "@example.test").build());
        TestUsers.markVerified(userRepository, u);
        return tokenIssuer.issue(u.getId());
    }

    private ResultActions rotate(long id, String bearer) throws Exception {
        return mockMvc.perform(post("/api/workflows/" + id + "/rotate-token")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + bearer));
    }

    private ResultActions postHook(String endpointToken) throws Exception {
        return mockMvc.perform(post("/hooks/" + endpointToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"msg\":\"hi\"}"));
    }

    @BeforeEach
    void createWorkflow() throws Exception {
        jwt = newUserJwt("rotate");
        String json = mockMvc.perform(post("/api/workflows")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(BODY)))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        workflowId = ((Number) JsonPath.read(json, "$.id")).longValue();
        oldToken = JsonPath.read(json, "$.endpointToken");
    }

    @Test
    void rotateReturnsNewTokenDifferentFromOld() throws Exception {
        String json = rotate(workflowId, jwt)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(workflowId))
                .andExpect(jsonPath("$.endpointToken").value(org.hamcrest.Matchers.matchesPattern("[A-Za-z0-9_-]{43}")))
                .andExpect(jsonPath("$.webhookSecret").doesNotExist())
                .andExpect(jsonPath("$.targetHeaders").doesNotExist())
                .andReturn().getResponse().getContentAsString();

        String newToken = JsonPath.read(json, "$.endpointToken");
        assertThat(newToken).isNotEqualTo(oldToken);
        assertThat(workflowRepository.findById(workflowId).orElseThrow().getEndpointToken()).isEqualTo(newToken);
    }

    @Test
    void oldTokenStopsWorkingAndNewTokenIsFound() throws Exception {
        // Point delivery at loopback (bypassing the API's SSRF check on purpose): a request that
        // finds the workflow is then stopped by the SSRF guard at delivery time (502), so this
        // test proves the token lookup without making a real network call.
        Workflow workflow = workflowRepository.findById(workflowId).orElseThrow();
        workflow.setTargetUrl("http://127.0.0.1/hook");
        workflowRepository.saveAndFlush(workflow);

        String json = rotate(workflowId, jwt).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String newToken = JsonPath.read(json, "$.endpointToken");

        postHook(oldToken).andExpect(status().isNotFound());
        int newStatus = postHook(newToken).andReturn().getResponse().getStatus();
        assertThat(newStatus).isNotEqualTo(404).isEqualTo(502);
    }

    @Test
    void otherUsersWorkflowGives404AndTokenIsUnchanged() throws Exception {
        String otherJwt = newUserJwt("intruder");

        rotate(workflowId, otherJwt)
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("workflow_not_found"));

        assertThat(workflowRepository.findById(workflowId).orElseThrow().getEndpointToken()).isEqualTo(oldToken);
    }

    @Test
    void noJwtGives401() throws Exception {
        mockMvc.perform(post("/api/workflows/" + workflowId + "/rotate-token"))
                .andExpect(status().isUnauthorized());

        assertThat(workflowRepository.findById(workflowId).orElseThrow().getEndpointToken()).isEqualTo(oldToken);
    }
}
