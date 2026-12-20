package io.conduit.security;

import io.conduit.entity.User;
import io.conduit.repository.UserRepository;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Spring Boot turns every Filter BEAN into a servlet filter for all URLs. The API key filter
// must not be a bean: it should exist only inside the Spring Security chain and run once per request.
// Needs the Docker Postgres (port 5433).
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class ApiKeyFilterRegistrationTest {

    @Autowired
    private ApplicationContext context;
    @Autowired
    private FilterChainProxy springSecurityFilterChain;
    @Autowired
    private MockMvc mockMvc;
    @MockitoSpyBean
    private UserRepository userRepository;
    // Not used here. Same mock field as RegisterRaceIntegrationTest, so the two share one Spring context.
    @MockitoBean
    private TurnstileVerifier turnstileVerifier;

    @Test
    void filterIsNotABeanNorAServletFilterRegistration() {
        assertThat(context.getBeanNamesForType(ApiKeyAuthenticationFilter.class)).isEmpty();
        assertThat(context.getBeansOfType(FilterRegistrationBean.class).values())
                .noneMatch(reg -> reg.getFilter() instanceof ApiKeyAuthenticationFilter);
    }

    @Test
    void filterIsInsideTheSecurityChain() {
        assertThat(springSecurityFilterChain.getFilterChains())
                .flatExtracting(chain -> chain.getFilters())
                .extracting(Filter::getClass)
                .containsOnlyOnce(ApiKeyAuthenticationFilter.class);
    }

    @Test
    void keyIsLookedUpExactlyOncePerRequest() throws Exception {
        String apiKey = ApiKeys.generate();
        User user = User.builder().email("once-" + UUID.randomUUID() + "@example.test").build();
        user.setApiKeyHash(ApiKeys.hash(apiKey));
        userRepository.saveAndFlush(user);

        mockMvc.perform(get("/api/auth/me").header(ApiKeyAuthenticationFilter.HEADER, apiKey))
                .andExpect(status().isOk());

        verify(userRepository, times(1)).findByApiKeyHash(anyString());
    }
}
