package io.conduit.controller;

import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import io.conduit.entity.User;
import io.conduit.repository.UserRepository;
import io.conduit.security.JwtConfig;
import io.conduit.security.JwtProperties;
import io.conduit.security.TokenIssuer;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.UUID;

import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Real tokens from TokenIssuer (not the jwt() test shortcut), so the actual decoder,
// signature check and expiry check run. Needs the Docker Postgres (port 5433).
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class ApiSecurityIntegrationTest {

    private static final String ME = "/api/auth/me";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TokenIssuer tokenIssuer;

    @Autowired
    private JwtEncoder jwtEncoder;

    @Autowired
    private JwtProperties jwtProperties;

    @Autowired
    private UserRepository userRepository;

    private User createUser() {
        return userRepository.saveAndFlush(
                User.builder().email("sec-" + UUID.randomUUID() + "@example.test").build());
    }

    private ResultActions getMe(String token) throws Exception {
        return mockMvc.perform(get(ME).header(HttpHeaders.AUTHORIZATION, "Bearer " + token));
    }

    // --- 401 cases ---

    @Test
    void noTokenGives401WithBearerChallenge() throws Exception {
        mockMvc.perform(get(ME))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, startsWith("Bearer")));
    }

    @Test
    void noTokenOnUnknownApiPathGives401NotA404() throws Exception {
        // Unauthenticated callers must not be able to discover which /api paths exist.
        mockMvc.perform(get("/api/does-not-exist")).andExpect(status().isUnauthorized());
    }

    @Test
    void garbageTokenGives401() throws Exception {
        getMe("not.a.jwt").andExpect(status().isUnauthorized());
        getMe("garbage").andExpect(status().isUnauthorized());
    }

    @Test
    void expiredTokenGives401() throws Exception {
        User user = createUser();
        // Issued 2 hours ago with a 1 hour lifetime -> expired 1 hour ago (well past the 60 s clock skew).
        Clock twoHoursAgo = Clock.fixed(Instant.now().minus(Duration.ofHours(2)), ZoneOffset.UTC);
        String expired = new TokenIssuer(jwtEncoder, jwtProperties, twoHoursAgo).issue(user.getId());

        getMe(expired).andExpect(status().isUnauthorized());
    }

    @Test
    void tokenSignedWithDifferentSecretGives401() throws Exception {
        User user = createUser();
        JwtProperties otherProps = new JwtProperties("a-completely-different-secret-of-40-bytes", Duration.ofHours(1));
        JwtEncoder otherEncoder = new JwtConfig(otherProps).jwtEncoder();
        String forged = new TokenIssuer(otherEncoder, otherProps, Clock.systemUTC()).issue(user.getId());

        getMe(forged).andExpect(status().isUnauthorized());
    }

    @Test
    void algNoneTokenGives401() throws Exception {
        User user = createUser();
        // An unsigned token ("alg":"none") with otherwise valid claims: must never be accepted.
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject(user.getId().toString())
                .issueTime(new Date())
                .expirationTime(Date.from(Instant.now().plus(Duration.ofHours(1))))
                .build();
        String unsigned = new PlainJWT(claims).serialize();

        getMe(unsigned).andExpect(status().isUnauthorized());
    }

    @Test
    void tokenForDeletedUserGives401() throws Exception {
        User user = createUser();
        String token = tokenIssuer.issue(user.getId());
        userRepository.delete(user);
        userRepository.flush();

        getMe(token)
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_token"));
    }

    // --- success case ---

    @Test
    void validTokenReturnsCallersIdAndEmail() throws Exception {
        User user = createUser();

        getMe(tokenIssuer.issue(user.getId()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(user.getId()))
                .andExpect(jsonPath("$.email").value(user.getEmail()))
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
    }

    // --- webhook ingest is unchanged ---

    @Test
    void hooksUnknownTokenStill404WithoutAnyToken() throws Exception {
        mockMvc.perform(post("/hooks/no-such-token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isNotFound());
    }

    @Test
    void hooksIgnoreSendersOwnAuthorizationHeader() throws Exception {
        // A sender's unrelated "Authorization: Bearer ..." must not turn a webhook into a 401.
        mockMvc.perform(post("/hooks/no-such-token")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer garbage")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isNotFound());
    }
}
