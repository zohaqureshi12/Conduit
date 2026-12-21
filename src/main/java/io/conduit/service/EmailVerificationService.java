package io.conduit.service;

import io.conduit.entity.TokenPurpose;
import io.conduit.entity.User;
import io.conduit.entity.UserToken;
import io.conduit.exception.InvalidEmailTokenException;
import io.conduit.exception.InvalidTokenException;
import io.conduit.mail.VerificationEmailRequested;
import io.conduit.repository.UserRepository;
import io.conduit.repository.UserTokenRepository;
import io.conduit.security.ApiKeys;
import io.conduit.security.RandomTokens;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.OffsetDateTime;

// Creates and uses up email verification tokens. Never logs the token, its hash or the email address.
@Service
@RequiredArgsConstructor
public class EmailVerificationService {

    static final Duration TOKEN_TTL = Duration.ofHours(24);

    private final UserTokenRepository userTokenRepository;
    private final UserRepository userRepository;
    private final ApplicationEventPublisher events;
    private final Clock clock;

    // MANDATORY: fails if the caller has no transaction. Without one, Spring would silently drop the
    // after-commit event and no email would ever be sent.
    @Transactional(propagation = Propagation.MANDATORY)
    public void start(User user) {
        String rawToken = RandomTokens.generate();
        userTokenRepository.save(UserToken.builder()
                .user(user)
                .purpose(TokenPurpose.VERIFY_EMAIL)
                // Same SHA-256 as API keys: 256 random bits cannot be guessed, so a slow hash adds nothing.
                .tokenHash(ApiKeys.hash(rawToken))
                .expiresAt(OffsetDateTime.now(clock).plus(TOKEN_TTL))
                .build());
        events.publishEvent(new VerificationEmailRequested(user.getId(), user.getEmail(), rawToken));
    }

    // Replaces the user's unused links with a new one. Does nothing if the user is already verified.
    // Two parallel calls can leave two working links. That is harmless (same inbox, single use), and the
    // user row is deliberately not locked: verify() locks token then user, so locking user then token
    // here could deadlock with it.
    @Transactional
    public void resend(Long userId) {
        // A valid JWT for a deleted user must not work.
        User user = userRepository.findById(userId).orElseThrow(InvalidTokenException::new);
        if (user.getEmailVerifiedAt() != null) {
            return;
        }
        userTokenRepository.deleteUnused(userId, TokenPurpose.VERIFY_EMAIL);
        start(user);
    }

    // One transaction: if marking the user fails, the token is not used up either.
    // Locks token then user, the opposite of PasswordService: see the lock order comment there.
    @Transactional
    public void verify(String rawToken) {
        OffsetDateTime now = OffsetDateTime.now(clock);
        Long userId = userTokenRepository
                .consume(ApiKeys.hash(rawToken), TokenPurpose.VERIFY_EMAIL, now)
                .orElseThrow(InvalidEmailTokenException::new);
        userRepository.markEmailVerified(userId, now);
    }
}
