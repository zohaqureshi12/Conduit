package io.conduit.controller;

import com.jayway.jsonpath.JsonPath;
import io.conduit.entity.User;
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
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// User B must not be able to see, change or delete user A's workflow, and must not even
// learn that it exists: the answer is the same 404 as for an id that does not exist.
// Needs the Docker Postgres (port 5433).
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class WorkflowOwnershipIntegrationTest {

    private static final String BASE = "/api/workflows";
    private static final Map<String, Object> BODY =
            Map.of("name", "A's workflow", "targetUrl", "https://1.1.1.1/x", "targetType", "GENERIC");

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

    private String tokenA;
    private String tokenB;
    private long workflowOfA;

    private String newUserToken(String prefix) {
        User u = userRepository.saveAndFlush(
                User.builder().email(prefix + "-" + UUID.randomUUID() + "@example.test").build());
        TestUsers.markVerified(userRepository, u);
        return tokenIssuer.issue(u.getId());
    }

    private ResultActions as(String token, MockHttpServletRequestBuilder request, Map<String, Object> body)
            throws Exception {
        request.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(body));
        }
        return mockMvc.perform(request);
    }

    @BeforeEach
    void setUp() throws Exception {
        tokenA = newUserToken("owner-a");
        tokenB = newUserToken("other-b");
        String json = as(tokenA, post(BASE), BODY).andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        workflowOfA = ((Number) JsonPath.read(json, "$.id")).longValue();
    }

    @Test
    void otherUserGets404OnGetPutDelete() throws Exception {
        String url = BASE + "/" + workflowOfA;
        Map<String, Object> hijack =
                Map.of("name", "hijacked", "targetUrl", "https://8.8.8.8/steal", "targetType", "GENERIC");

        String getBody = as(tokenB, get(url), null)
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("workflow_not_found"))
                .andReturn().getResponse().getContentAsString();
        as(tokenB, put(url), hijack).andExpect(status().isNotFound());
        as(tokenB, delete(url), null).andExpect(status().isNotFound());

        // Indistinguishable from an id that does not exist at all.
        String missingBody = as(tokenB, get(BASE + "/" + Long.MAX_VALUE), null)
                .andExpect(status().isNotFound())
                .andReturn().getResponse().getContentAsString();
        assertThat(getBody).isEqualTo(missingBody);

        // A's workflow is untouched.
        var saved = workflowRepository.findById(workflowOfA).orElseThrow();
        assertThat(saved.getName()).isEqualTo("A's workflow");
        assertThat(saved.getTargetUrl()).isEqualTo("https://1.1.1.1/x");
    }

    @Test
    void otherUsersListDoesNotContainIt() throws Exception {
        String listB = as(tokenB, get(BASE), null)
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        List<Number> idsB = JsonPath.read(listB, "$[*].id");
        assertThat(idsB).isEmpty();

        String listA = as(tokenA, get(BASE), null).andReturn().getResponse().getContentAsString();
        List<Number> idsA = JsonPath.read(listA, "$[*].id");
        assertThat(idsA).extracting(Number::longValue).containsExactly(workflowOfA);
    }
}
