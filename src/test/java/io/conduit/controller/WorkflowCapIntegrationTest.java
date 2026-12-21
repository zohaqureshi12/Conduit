package io.conduit.controller;

import com.jayway.jsonpath.JsonPath;
import io.conduit.entity.User;
import io.conduit.repository.UserRepository;
import io.conduit.security.TokenIssuer;
import io.conduit.support.TestUsers;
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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// conduit.workflows.max-per-user is 10 (application.yaml). Needs the Docker Postgres (port 5433).
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class WorkflowCapIntegrationTest {

    private static final int MAX = 10;
    private static final Map<String, Object> BODY =
            Map.of("name", "cap test", "targetUrl", "https://1.1.1.1/x", "targetType", "GENERIC");

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private TokenIssuer tokenIssuer;

    private String newUserToken() {
        User u = userRepository.saveAndFlush(
                User.builder().email("cap-" + UUID.randomUUID() + "@example.test").build());
        TestUsers.markVerified(userRepository, u);
        return tokenIssuer.issue(u.getId());
    }

    private ResultActions create(String token) throws Exception {
        return mockMvc.perform(post("/api/workflows")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(BODY)));
    }

    @Test
    void eleventhCreateGives409AndDeletingFreesASlot() throws Exception {
        String token = newUserToken();
        long firstId = -1;
        for (int i = 0; i < MAX; i++) {
            String json = create(token).andExpect(status().isCreated())
                    .andReturn().getResponse().getContentAsString();
            if (i == 0) {
                firstId = ((Number) JsonPath.read(json, "$.id")).longValue();
            }
        }

        create(token)
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("workflow_limit_reached"));

        mockMvc.perform(delete("/api/workflows/" + firstId).header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isNoContent());
        create(token).andExpect(status().isCreated());
    }

    @Test
    void capIsPerUser() throws Exception {
        String full = newUserToken();
        for (int i = 0; i < MAX; i++) {
            create(full).andExpect(status().isCreated());
        }

        create(newUserToken()).andExpect(status().isCreated());
    }
}
