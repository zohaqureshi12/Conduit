package io.conduit.controller;

import io.conduit.entity.User;
import io.conduit.repository.UserRepository;
import io.conduit.security.TurnstileVerifier;
import io.conduit.support.TestTurnstile;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;
import tools.jackson.databind.ObjectMapper;

import java.util.Map;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Simulates two parallel registrations: the second one's existsByEmail check runs
// before the first has committed, so it says "free". The real Postgres UNIQUE constraint
// must then turn the insert into 409, not 500. Needs the Docker Postgres (port 5433).
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class RegisterRaceIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockitoSpyBean
    private UserRepository userRepository;
    // Same mock field as ApiKeyFilterRegistrationTest, so the two keep sharing one Spring context.
    @MockitoBean
    private TurnstileVerifier turnstileVerifier;

    @Test
    void uniqueViolationOnEmailGives409() throws Exception {
        String email = "race-" + UUID.randomUUID() + "@example.test";
        userRepository.saveAndFlush(User.builder().email(email).build()); // the "other" request won
        doReturn(false).when(userRepository).existsByEmail(anyString());  // our check lost the race

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                Map.of("email", email, "password", "correct-horse-battery",
                                        "turnstileToken", TestTurnstile.DUMMY_TOKEN))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("email_taken"));

        // Proves the 409 came from the DB constraint: register() really attempted the insert
        // (setup save + register save). Without the spy, existsByEmail would have stopped it first.
        verify(userRepository, times(2)).saveAndFlush(any());
    }
}
