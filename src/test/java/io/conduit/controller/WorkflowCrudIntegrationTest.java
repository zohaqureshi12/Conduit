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
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Real JWTs from TokenIssuer; public IP-literal target URLs so the SSRF check needs no DNS.
// Needs the Docker Postgres (port 5433). @Transactional rolls everything back.
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class WorkflowCrudIntegrationTest {

    private static final String BASE = "/api/workflows";
    private static final String SAFE_URL = "https://1.1.1.1/x";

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

    private User user;
    private String token;

    @BeforeEach
    void createCaller() {
        user = userRepository.saveAndFlush(
                User.builder().email("wf-" + UUID.randomUUID() + "@example.test").build());
        TestUsers.markVerified(userRepository, user);
        token = tokenIssuer.issue(user.getId());
    }

    private static Map<String, Object> validBody() {
        Map<String, Object> body = new HashMap<>();
        body.put("name", "My workflow");
        body.put("targetUrl", SAFE_URL);
        body.put("targetType", "DISCORD");
        return body;
    }

    private ResultActions send(MockHttpServletRequestBuilder request, Map<String, Object> body) throws Exception {
        request.header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
        if (body != null) {
            request.contentType(MediaType.APPLICATION_JSON).content(objectMapper.writeValueAsString(body));
        }
        return mockMvc.perform(request);
    }

    private long create(Map<String, Object> body) throws Exception {
        String json = send(post(BASE), body).andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return ((Number) JsonPath.read(json, "$.id")).longValue();
    }

    // --- happy path ---

    @Test
    void createReturns201WithServerGeneratedFields() throws Exception {
        send(post(BASE), validBody())
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").isNumber())
                .andExpect(jsonPath("$.name").value("My workflow"))
                .andExpect(jsonPath("$.targetUrl").value(SAFE_URL))
                .andExpect(jsonPath("$.targetType").value("DISCORD"))
                .andExpect(jsonPath("$.endpointToken").value(org.hamcrest.Matchers.matchesPattern("[A-Za-z0-9_-]{43}")))
                .andExpect(jsonPath("$.transformMode").value("TEMPLATE"))
                .andExpect(jsonPath("$.isActive").value(true))
                .andExpect(jsonPath("$.hasSecret").value(false))
                .andExpect(jsonPath("$.hasHeaders").value(false))
                .andExpect(jsonPath("$.createdAt").exists());
    }

    @Test
    void listGetUpdateDeleteLifecycle() throws Exception {
        long first = create(validBody());
        long second = create(validBody());

        send(get(BASE), null)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].id").value(first))   // ordered by id
                .andExpect(jsonPath("$[1].id").value(second));

        send(get(BASE + "/" + first), null)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(first));

        String tokenBefore = workflowRepository.findById(first).orElseThrow().getEndpointToken();
        Map<String, Object> update = validBody();
        update.put("name", "Renamed");
        update.put("targetUrl", "https://8.8.8.8/hook");
        update.put("targetType", "SLACK");
        update.put("template", "Hello {{user.name}}");
        send(put(BASE + "/" + first), update)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("Renamed"))
                .andExpect(jsonPath("$.targetUrl").value("https://8.8.8.8/hook"))
                .andExpect(jsonPath("$.targetType").value("SLACK"))
                .andExpect(jsonPath("$.template").value("Hello {{user.name}}"))
                .andExpect(jsonPath("$.endpointToken").value(tokenBefore)); // never changes

        send(delete(BASE + "/" + first), null).andExpect(status().isNoContent());
        send(get(BASE + "/" + first), null)
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error").value("workflow_not_found"));
    }

    @Test
    void putWithSecretAndIsActiveOmittedKeepsBoth() throws Exception {
        Map<String, Object> body = validBody();
        body.put("webhookSecret", "s3cret-value");
        body.put("isActive", false);
        long id = create(body);

        // Neither field in the PUT body -> both keep their current values.
        send(put(BASE + "/" + id), validBody())
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasSecret").value(true))
                .andExpect(jsonPath("$.isActive").value(false));

        Workflow saved = workflowRepository.findById(id).orElseThrow();
        assertThat(saved.getWebhookSecret()).isEqualTo("s3cret-value");
        assertThat(saved.getIsActive()).isFalse();
    }

    @Test
    void workflowCreatedThroughApiIsFoundByHooksTokenLookup() throws Exception {
        String json = send(post(BASE), validBody()).andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        String endpointToken = JsonPath.read(json, "$.endpointToken");
        long id = ((Number) JsonPath.read(json, "$.id")).longValue();

        // The same lookup WebhookService uses for POST /hooks/{endpointToken}.
        assertThat(workflowRepository.findByEndpointToken(endpointToken))
                .hasValueSatisfying(w -> assertThat(w.getId()).isEqualTo(id));
    }

    @Test
    void timestampsAreUtcInCreateGetAndUpdateResponses() throws Exception {
        String created = send(post(BASE), validBody()).andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        long id = ((Number) JsonPath.read(created, "$.id")).longValue();
        String fetched = send(get(BASE + "/" + id), null).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String updated = send(put(BASE + "/" + id), validBody()).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        for (String json : new String[]{created, fetched, updated}) {
            assertThat((String) JsonPath.read(json, "$.createdAt")).endsWith("Z");
            assertThat((String) JsonPath.read(json, "$.updatedAt")).endsWith("Z");
        }
    }

    // --- redaction ---

    @Test
    void responseNeverContainsSecretOrHeaderValues() throws Exception {
        String secret = "super-secret-" + UUID.randomUUID();
        Map<String, Object> body = validBody();
        body.put("webhookSecret", secret);

        String created = send(post(BASE), body)
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.hasSecret").value(true))
                .andExpect(jsonPath("$.webhookSecret").doesNotExist())
                .andExpect(jsonPath("$.targetHeaders").doesNotExist())
                .andReturn().getResponse().getContentAsString();
        assertThat(created).doesNotContain(secret);
        long id = ((Number) JsonPath.read(created, "$.id")).longValue();

        String listed = send(get(BASE), null).andReturn().getResponse().getContentAsString();
        assertThat(listed).doesNotContain(secret).doesNotContain("webhookSecret").doesNotContain("targetHeaders");

        // "" removes the secret.
        Map<String, Object> clear = validBody();
        clear.put("webhookSecret", "");
        send(put(BASE + "/" + id), clear)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasSecret").value(false));
        assertThat(workflowRepository.findById(id).orElseThrow().getWebhookSecret()).isNull();
    }

    // --- mass assignment ---

    @Test
    void serverControlledFieldsInBodyAreIgnored() throws Exception {
        User other = userRepository.saveAndFlush(
                User.builder().email("other-" + UUID.randomUUID() + "@example.test").build());
        Map<String, Object> body = validBody();
        body.put("id", 999999);
        body.put("userId", other.getId());
        body.put("user", Map.of("id", other.getId()));
        body.put("endpointToken", "attacker-chosen-token");
        body.put("transformMode", "AI");
        body.put("rateLimitPerMin", 1);
        body.put("targetHeaders", "{\"X-Evil\":\"1\"}");

        String json = send(post(BASE), body)
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.transformMode").value("TEMPLATE"))
                .andExpect(jsonPath("$.hasHeaders").value(false))
                .andReturn().getResponse().getContentAsString();
        long id = ((Number) JsonPath.read(json, "$.id")).longValue();

        Workflow saved = workflowRepository.findById(id).orElseThrow();
        assertThat(id).isNotEqualTo(999999L);
        assertThat(saved.getUser().getId()).isEqualTo(user.getId());
        assertThat(saved.getEndpointToken()).isNotEqualTo("attacker-chosen-token");
        assertThat(saved.getRateLimitPerMin()).isEqualTo(30); // column default
        assertThat(saved.getTargetHeaders()).isNull();
    }

    // --- rejected input ---

    @Test
    void unsafeTargetUrlsGive400WithoutEchoingTheUrl() throws Exception {
        for (String url : new String[]{"http://127.0.0.1/x", "http://169.254.169.254/latest"}) {
            Map<String, Object> body = validBody();
            body.put("targetUrl", url);

            String response = send(post(BASE), body)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("unsafe_target_url"))
                    .andReturn().getResponse().getContentAsString();
            assertThat(response).doesNotContain(url).doesNotContain("127.0.0.1").doesNotContain("169.254");
        }
        assertThat(workflowRepository.countByUserId(user.getId())).isZero();
    }

    @Test
    void unsafeTargetUrlOnUpdateGives400AndKeepsOldUrl() throws Exception {
        long id = create(validBody());
        Map<String, Object> body = validBody();
        body.put("targetUrl", "http://127.0.0.1/x");

        send(put(BASE + "/" + id), body)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("unsafe_target_url"));
        assertThat(workflowRepository.findById(id).orElseThrow().getTargetUrl()).isEqualTo(SAFE_URL);
    }

    @Test
    void invalidTargetTypeGives400() throws Exception {
        Map<String, Object> body = validBody();
        body.put("targetType", "TELEGRAM");

        send(post(BASE), body)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("validation_failed"))
                .andExpect(jsonPath("$.fields.targetType").exists());
    }

    @Test
    void missingRequiredFieldsGive400() throws Exception {
        send(post(BASE), new HashMap<>())
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fields.name").exists())
                .andExpect(jsonPath("$.fields.targetUrl").exists())
                .andExpect(jsonPath("$.fields.targetType").exists());
    }

    @Test
    void nonNumericIdGives400() throws Exception {
        send(get(BASE + "/abc"), null)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_parameter"));
    }
}
