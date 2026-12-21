package io.conduit.service;

import io.conduit.dto.RegisterRequest;
import io.conduit.exception.EmailTakenException;
import io.conduit.repository.UserRepository;
import io.conduit.security.TokenIssuer;
import io.conduit.support.TestTurnstile;
import org.hibernate.exception.ConstraintViolationException;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.sql.SQLException;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

// Unit test (no Spring, no DB) for how register() maps constraint violations.
class AuthServiceTest {

    private final UserRepository userRepository = mock(UserRepository.class);
    private final AuthService authService =
            new AuthService(userRepository, mock(PasswordEncoder.class), mock(TokenIssuer.class),
                    mock(EmailVerificationService.class));

    private static DataIntegrityViolationException violation(String constraintName) {
        return new DataIntegrityViolationException("violation",
                new ConstraintViolationException("violation", new SQLException("violation"), constraintName));
    }

    @Test
    void emailUniqueViolationBecomesEmailTaken() {
        when(userRepository.saveAndFlush(any())).thenThrow(violation("users_email_key"));

        assertThatThrownBy(() -> authService.register(
                new RegisterRequest("a@example.test", "correct-horse", TestTurnstile.DUMMY_TOKEN)))
                .isInstanceOf(EmailTakenException.class);
    }

    @Test
    void otherViolationIsNotReportedAsEmailTaken() {
        when(userRepository.saveAndFlush(any())).thenThrow(violation("users_api_key_hash_key"));

        assertThatThrownBy(() -> authService.register(
                new RegisterRequest("a@example.test", "correct-horse", TestTurnstile.DUMMY_TOKEN)))
                .isInstanceOf(DataIntegrityViolationException.class);
    }
}
