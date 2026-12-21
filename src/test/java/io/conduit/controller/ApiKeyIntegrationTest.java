package io.conduit.controller;

import com.jayway.jsonpath.JsonPath;
import io.conduit.entity.User;
import io.conduit.repository.UserRepository;
import io.conduit.security.ApiKeyAuthenticationFilter;
import io.conduit.security.ApiKeys;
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

import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Needs the Docker Postgres (port 5433). @Transactional rolls everything back.
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class ApiKeyIntegrationTest {

    private static final String KEY_URL = "/api/auth/api-key";
    private static final String KEY = ApiKeyAuthenticationFilter.HEADER;

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private TokenIssuer tokenIssuer;

    private User user;
    private String jwt;

    @BeforeEach
    void createUser() {
        user = userRepository.saveAndFlush(
                User.builder().email("key-" + UUID.randomUUID() + "@example.test").build());
        jwt = tokenIssuer.issue(user.getId());
    }

    private ResultActions withJwt(MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request.header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt));
    }

    private ResultActions withKey(MockHttpServletRequestBuilder request, String apiKey) throws Exception {
        return mockMvc.perform(request.header(KEY, apiKey));
    }

    private String generateKey() throws Exception {
        String json = withJwt(post(KEY_URL)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(json, "$.apiKey");
    }

    @Test
    void generatedKeyHasPrefixAndOnlyItsHashIsStored() throws Exception {
        String apiKey = generateKey();

        assertThat(apiKey).startsWith("cdt_").hasSize(4 + 43);
        String stored = userRepository.findById(user.getId()).orElseThrow().getApiKeyHash();
        assertThat(stored)
                .matches("[0-9a-f]{64}")
                .isEqualTo(ApiKeys.hash(apiKey))
                .doesNotContain(apiKey.substring(4));
    }

    @Test
    void keyWorksOnWorkflowsAndMe() throws Exception {
        TestUsers.markVerified(userRepository, user);
        String apiKey = generateKey();

        withKey(get("/api/auth/me"), apiKey)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(user.getId()))
                .andExpect(jsonPath("$.email").value(user.getEmail()));
        withKey(get("/api/workflows"), apiKey).andExpect(status().isOk());

        Map<String, Object> body =
                Map.of("name", "via key", "targetUrl", "https://1.1.1.1/x", "targetType", "GENERIC");
        mockMvc.perform(post("/api/workflows").header(KEY, apiKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(body)))
                .andExpect(status().isCreated());
    }

    @Test
    void wrongKeyGives401() throws Exception {
        generateKey();

        withKey(get("/api/workflows"), "cdt_" + "x".repeat(43))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_api_key"));
        withKey(get("/api/workflows"), "").andExpect(status().isUnauthorized());
    }

    @Test
    void oldKeyStopsWorkingAfterRegenerate() throws Exception {
        String oldKey = generateKey();
        String newKey = generateKey();

        withKey(get("/api/auth/me"), oldKey).andExpect(status().isUnauthorized());
        withKey(get("/api/auth/me"), newKey).andExpect(status().isOk());
    }

    @Test
    void revokedKeyGives401() throws Exception {
        String apiKey = generateKey();

        withJwt(delete(KEY_URL)).andExpect(status().isNoContent());

        withKey(get("/api/auth/me"), apiKey).andExpect(status().isUnauthorized());
        assertThat(userRepository.findById(user.getId()).orElseThrow().getApiKeyHash()).isNull();
    }

    @Test
    void managingKeysWithAnApiKeyGives403() throws Exception {
        String apiKey = generateKey();

        withKey(post(KEY_URL), apiKey).andExpect(status().isForbidden());
        withKey(delete(KEY_URL), apiKey).andExpect(status().isForbidden());

        // The key was neither replaced nor revoked.
        assertThat(userRepository.findById(user.getId()).orElseThrow().getApiKeyHash())
                .isEqualTo(ApiKeys.hash(apiKey));
    }

    @Test
    void managingKeysWithoutAnyCredentialGives401() throws Exception {
        mockMvc.perform(post(KEY_URL)).andExpect(status().isUnauthorized());
    }

    @Test
    void keyAndBearerTogetherGive401() throws Exception {
        String apiKey = generateKey();

        mockMvc.perform(get("/api/auth/me")
                        .header(KEY, apiKey)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("ambiguous_credentials"));
    }

    @Test
    void apiKeyHeaderOnHooksIsIgnored() throws Exception {
        mockMvc.perform(post("/hooks/no-such-token")
                        .header(KEY, "garbage")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isNotFound());
    }
}
