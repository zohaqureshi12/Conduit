package io.conduit.service;

import io.conduit.dto.VerifyEmailRequest;
import io.conduit.entity.TokenPurpose;
import io.conduit.entity.User;
import io.conduit.entity.UserToken;
import io.conduit.exception.InvalidEmailTokenException;
import io.conduit.exception.InvalidTokenException;
import io.conduit.mail.VerificationEmailRequested;
import io.conduit.repository.UserRepository;
import io.conduit.repository.UserTokenRepository;
import io.conduit.security.ApiKeys;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.context.ApplicationEventPublisher;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

// Unit test (no Spring, no DB) with a fixed clock.
class EmailVerificationServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-15T10:00:00Z");
    private static final OffsetDateTime NOW_UTC = NOW.atOffset(ZoneOffset.UTC);
    private static final String EMAIL = "a@example.test";

    private final UserTokenRepository userTokenRepository = mock(UserTokenRepository.class);
    private final UserRepository userRepository = mock(UserRepository.class);
    private final ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);
    private final EmailVerificationService service = new EmailVerificationService(
            userTokenRepository, userRepository, events, Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void startSavesOnlyTheHashAndPublishesTheRawToken() {
        User user = User.builder().id(7L).email(EMAIL).build();

        service.start(user);

        ArgumentCaptor<UserToken> saved = ArgumentCaptor.forClass(UserToken.class);
        verify(userTokenRepository).save(saved.capture());
        // Object, not the record type: publishEvent is overloaded and we call the (Object) version.
        ArgumentCaptor<Object> published = ArgumentCaptor.forClass(Object.class);
        verify(events).publishEvent(published.capture());

        VerificationEmailRequested event = (VerificationEmailRequested) published.getValue();
        assertThat(event.userId()).isEqualTo(7L);
        assertThat(event.email()).isEqualTo(EMAIL);
        assertThat(event.rawToken()).matches("[A-Za-z0-9_-]{43}");

        UserToken token = saved.getValue();
        assertThat(token.getUser()).isSameAs(user);
        assertThat(token.getPurpose()).isEqualTo(TokenPurpose.VERIFY_EMAIL);
        assertThat(token.getTokenHash()).isEqualTo(ApiKeys.hash(event.rawToken())).isNotEqualTo(event.rawToken());
        assertThat(token.getExpiresAt()).isEqualTo(NOW_UTC.plusHours(24));
        assertThat(token.getUsedAt()).isNull();
    }

    @Test
    void verifyLooksUpTheHashAndMarksTheUser() {
        when(userTokenRepository.consume(ApiKeys.hash("raw-token"), TokenPurpose.VERIFY_EMAIL, NOW_UTC))
                .thenReturn(Optional.of(7L));

        service.verify("raw-token");

        verify(userRepository).markEmailVerified(7L, NOW_UTC);
    }

    @Test
    void verifyWithoutAMatchingRowMarksNobody() {
        when(userTokenRepository.consume(ApiKeys.hash("raw-token"), TokenPurpose.VERIFY_EMAIL, NOW_UTC))
                .thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.verify("raw-token")).isInstanceOf(InvalidEmailTokenException.class);
        verifyNoInteractions(userRepository);
    }

    @Test
    void resendDeletesUnusedTokensBeforeCreatingANewOne() {
        when(userRepository.findById(7L)).thenReturn(Optional.of(User.builder().id(7L).email(EMAIL).build()));

        service.resend(7L);

        // The other way round, the new token would be deleted too.
        InOrder order = inOrder(userTokenRepository);
        order.verify(userTokenRepository).deleteUnused(7L, TokenPurpose.VERIFY_EMAIL);
        order.verify(userTokenRepository).save(any());
        verify(events).publishEvent(any(Object.class));
    }

    @Test
    void resendForAVerifiedUserDoesNothing() {
        when(userRepository.findById(7L)).thenReturn(Optional.of(
                User.builder().id(7L).email(EMAIL).emailVerifiedAt(NOW_UTC).build()));

        service.resend(7L);

        verifyNoInteractions(userTokenRepository, events);
    }

    @Test
    void resendForADeletedUserIsRejected() {
        when(userRepository.findById(7L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.resend(7L)).isInstanceOf(InvalidTokenException.class);
        verifyNoInteractions(userTokenRepository, events);
    }

    @Test
    void toStringHidesSecrets() {
        assertThat(new VerificationEmailRequested(7L, EMAIL, "raw-token").toString())
                .contains("7").doesNotContain(EMAIL).doesNotContain("raw-token");
        assertThat(new VerifyEmailRequest("raw-token").toString()).doesNotContain("raw-token");
    }
}
