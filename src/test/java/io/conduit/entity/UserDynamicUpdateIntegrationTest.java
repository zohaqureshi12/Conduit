package io.conduit.entity;

import io.conduit.repository.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

// Proves @DynamicUpdate on User: saving one field of a user that was loaded earlier must not write the old
// password hash and token version back. Needs the Docker Postgres (port 5433).
@SpringBootTest
class UserDynamicUpdateIntegrationTest {

    private final String email = "dynamic-" + UUID.randomUUID() + "@example.test";

    @Autowired
    private UserRepository userRepository;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private PlatformTransactionManager transactionManager;

    @AfterEach
    void deleteUser() {
        jdbc.update("DELETE FROM users WHERE email = ?", email);
    }

    @Test
    void savingAStaleUserKeepsANewerPasswordAndTokenVersion() {
        Long id = userRepository.saveAndFlush(User.builder().email(email).passwordHash("old").build()).getId();

        new TransactionTemplate(transactionManager).executeWithoutResult(tx -> {
            User stale = userRepository.findById(id).orElseThrow();
            // Plain SQL, so Hibernate does not notice: "stale" still holds the old values.
            jdbc.update("UPDATE users SET password_hash = 'new', token_version = 1 WHERE id = ?", id);
            stale.setApiKeyHash(UUID.randomUUID().toString()); // written when the transaction commits
        });

        User saved = userRepository.findById(id).orElseThrow();
        assertThat(saved.getApiKeyHash()).isNotNull();
        assertThat(saved.getPasswordHash()).isEqualTo("new");
        assertThat(saved.getTokenVersion()).isEqualTo(1);
    }
}
