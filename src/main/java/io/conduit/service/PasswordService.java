package io.conduit.service;

import io.conduit.dto.ChangePasswordRequest;
import io.conduit.dto.ResetPasswordRequest;
import io.conduit.entity.TokenPurpose;
import io.conduit.entity.User;
import io.conduit.entity.UserToken;
import io.conduit.exception.InvalidEmailTokenException;
import io.conduit.exception.InvalidTokenException;
import io.conduit.exception.WrongPasswordException;
import io.conduit.mail.PasswordChanged;
import io.conduit.mail.PasswordResetRequested;
import io.conduit.repository.UserRepository;
import io.conduit.repository.UserTokenRepository;
import io.conduit.security.ApiKeys;
import io.conduit.security.RandomTokens;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;

// Forgot, reset and change password. Never logs an email, a token or a password.
//
// LOCK ORDER, do not change: every method locks the user row FIRST and then touches user_tokens, and must
// only ever touch rows with purpose RESET_PASSWORD. The guarantee that nothing deadlocks depends on both:
//   - User first: two resets of one user run one after the other instead of waiting for each other's tokens.
//   - RESET_PASSWORD only: EmailVerificationService.verify() locks a VERIFY_EMAIL token and then the user,
//     the opposite order. Touching VERIFY_EMAIL tokens here could make the two wait for each other
//     (a deadlock, which Postgres ends by failing one of them).
@Service
@RequiredArgsConstructor
public class PasswordService {

    static final Duration RESET_TOKEN_TTL = Duration.ofHours(1);

    private final UserRepository userRepository;
    private final UserTokenRepository userTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final ApplicationEventPublisher events;
    private final Clock clock;

    // Does nothing for an unknown email, and says nothing about it: the caller always gets the same answer.
    @Transactional
    public void forgot(String email) {
        userRepository.findByEmailForUpdate(AuthService.normalise(email)).ifPresent(user -> {
            userTokenRepository.deleteUnused(user.getId(), TokenPurpose.RESET_PASSWORD);
            String rawToken = RandomTokens.generate();
            userTokenRepository.save(UserToken.builder()
                    .user(user)
                    .purpose(TokenPurpose.RESET_PASSWORD)
                    .tokenHash(ApiKeys.hash(rawToken))
                    .expiresAt(OffsetDateTime.now(clock).plus(RESET_TOKEN_TTL))
                    .build());
            events.publishEvent(new PasswordResetRequested(user.getId(), user.getEmail(), rawToken));
        });
    }

    @Transactional
    public void reset(ResetPasswordRequest request) {
        String hash = ApiKeys.hash(request.token());
        // Only finds out whose row to lock. Whether the token may still be used is decided by consume().
        Long userId = userTokenRepository.findUserId(hash, TokenPurpose.RESET_PASSWORD)
                .orElseThrow(InvalidEmailTokenException::new);
        User user = userRepository.findByIdForUpdate(userId).orElseThrow(InvalidEmailTokenException::new);
        OffsetDateTime now = OffsetDateTime.now(clock);
        userTokenRepository.consume(hash, TokenPurpose.RESET_PASSWORD, now)
                .orElseThrow(InvalidEmailTokenException::new);

        // BCrypt is slow on purpose, so it runs only for a valid token.
        setPassword(user, request.newPassword());
        // The link reached this inbox, which proves the same thing as a verification link.
        if (user.getEmailVerifiedAt() == null) {
            user.setEmailVerifiedAt(now);
        }
        userTokenRepository.deleteUnused(userId, TokenPurpose.RESET_PASSWORD);
    }

    @Transactional
    public void change(Long userId, ChangePasswordRequest request) {
        // Locked before comparing: if a reset has just finished, we compare with the new password.
        User user = userRepository.findByIdForUpdate(userId).orElseThrow(InvalidTokenException::new);
        if (!AuthService.passwordMatches(passwordEncoder, request.currentPassword(), user.getPasswordHash())) {
            throw new WrongPasswordException();
        }
        setPassword(user, request.newPassword());
    }

    // Saved when the transaction commits. The higher token version logs out every existing JWT.
    private void setPassword(User user, String newPassword) {
        user.setPasswordHash(passwordEncoder.encode(newPassword));
        user.setTokenVersion(user.getTokenVersion() + 1);
        events.publishEvent(new PasswordChanged(user.getId(), user.getEmail()));
    }
}
