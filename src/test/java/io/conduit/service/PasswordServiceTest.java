package io.conduit.service;

import io.conduit.dto.ChangePasswordRequest;
import io.conduit.dto.ForgotPasswordRequest;
import io.conduit.dto.LoginRequest;
import io.conduit.dto.RegisterRequest;
import io.conduit.dto.ResetPasswordRequest;
import io.conduit.entity.TokenPurpose;
import io.conduit.entity.User;
import io.conduit.entity.UserToken;
import io.conduit.exception.InvalidEmailTokenException;
import io.conduit.exception.WrongPasswordException;
import io.conduit.mail.PasswordChanged;
import io.conduit.mail.PasswordResetRequested;
import io.conduit.repository.UserRepository;
import io.conduit.repository.UserTokenRepository;
import io.conduit.security.ApiKeys;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

// Unit test (no Spring, no DB) with a fixed clock.
class PasswordServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-15T10:00:00Z");
    private static final OffsetDateTime NOW_UTC = NOW.atOffset(ZoneOffset.UTC);
    private static final String EMAIL = "a@example.test";
    private static final String HASH = ApiKeys.hash("raw-token");
    private static final TokenPurpose RESET = TokenPurpose.RESET_PASSWORD;

    private final UserRepository users = mock(UserRepository.class);
    private final UserTokenRepository tokens = mock(UserTokenRepository.class);
    private final PasswordEncoder encoder = mock(PasswordEncoder.class);
    private final ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);
    private final PasswordService service =
            new PasswordService(users, tokens, encoder, events, Clock.fixed(NOW, ZoneOffset.UTC));

    private static User user() {
        return User.builder().id(7L).email(EMAIL).passwordHash("old-hash").tokenVersion(3).build();
    }

    @Test
    void forgotLocksTheUserThenReplacesOnlyResetTokens() {
        when(users.findByEmailForUpdate(EMAIL)).thenReturn(Optional.of(user()));

        service.forgot(" A@Example.TEST ");

        ArgumentCaptor<UserToken> saved = ArgumentCaptor.forClass(UserToken.class);
        InOrder order = inOrder(users, tokens);
        order.verify(users).findByEmailForUpdate(EMAIL);
        order.verify(tokens).deleteUnused(7L, RESET);
        order.verify(tokens).save(saved.capture());
        order.verifyNoMoreInteractions(); // in particular: no VERIFY_EMAIL tokens

        ArgumentCaptor<Object> published = ArgumentCaptor.forClass(Object.class);
        verify(events).publishEvent(published.capture());
        PasswordResetRequested event = (PasswordResetRequested) published.getValue();
        assertThat(saved.getValue().getPurpose()).isEqualTo(RESET);
        assertThat(saved.getValue().getTokenHash()).isEqualTo(ApiKeys.hash(event.rawToken()));
        assertThat(saved.getValue().getExpiresAt()).isEqualTo(NOW_UTC.plusHours(1));
    }

    @Test
    void forgotForAnUnknownEmailDoesNothing() {
        when(users.findByEmailForUpdate(EMAIL)).thenReturn(Optional.empty());

        service.forgot(EMAIL);

        verifyNoInteractions(tokens, events);
    }

    @Test
    void resetLocksTheUserBeforeTouchingOnlyResetTokens() {
        User user = user();
        when(tokens.findUserId(HASH, RESET)).thenReturn(Optional.of(7L));
        when(users.findByIdForUpdate(7L)).thenReturn(Optional.of(user));
        when(tokens.consume(HASH, RESET, NOW_UTC)).thenReturn(Optional.of(7L));
        when(encoder.encode("new-password")).thenReturn("new-hash");

        service.reset(new ResetPasswordRequest("raw-token", "new-password"));

        InOrder order = inOrder(users, tokens);
        order.verify(tokens).findUserId(HASH, RESET); // a plain read, takes no lock
        order.verify(users).findByIdForUpdate(7L);
        order.verify(tokens).consume(HASH, RESET, NOW_UTC);
        order.verify(tokens).deleteUnused(7L, RESET);
        order.verifyNoMoreInteractions(); // in particular: no VERIFY_EMAIL tokens

        assertThat(user.getPasswordHash()).isEqualTo("new-hash");
        assertThat(user.getTokenVersion()).isEqualTo(4);
        assertThat(user.getEmailVerifiedAt()).isEqualTo(NOW_UTC);
        verify(events).publishEvent(eq((Object) new PasswordChanged(7L, EMAIL)));
    }

    @Test
    void resetKeepsTheFirstVerificationTime() {
        User user = user();
        user.setEmailVerifiedAt(NOW_UTC.minusDays(5));
        when(tokens.findUserId(HASH, RESET)).thenReturn(Optional.of(7L));
        when(users.findByIdForUpdate(7L)).thenReturn(Optional.of(user));
        when(tokens.consume(HASH, RESET, NOW_UTC)).thenReturn(Optional.of(7L));

        service.reset(new ResetPasswordRequest("raw-token", "new-password"));

        assertThat(user.getEmailVerifiedAt()).isEqualTo(NOW_UTC.minusDays(5));
    }

    @Test
    void invalidTokenIsRejectedBeforeAnyBcryptWork() {
        ResetPasswordRequest request = new ResetPasswordRequest("raw-token", "new-password");

        // Unknown token.
        when(tokens.findUserId(HASH, RESET)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.reset(request)).isInstanceOf(InvalidEmailTokenException.class);
        verifyNoInteractions(users);

        // Known, but used or expired.
        when(tokens.findUserId(HASH, RESET)).thenReturn(Optional.of(7L));
        when(users.findByIdForUpdate(7L)).thenReturn(Optional.of(user()));
        when(tokens.consume(HASH, RESET, NOW_UTC)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.reset(request)).isInstanceOf(InvalidEmailTokenException.class);

        verifyNoInteractions(encoder, events);
    }

    @Test
    void changeRejectsAWrongTooLongOrMissingPassword() {
        User user = user();
        when(users.findByIdForUpdate(7L)).thenReturn(Optional.of(user));

        // The encoder mock answers "no match" for everything.
        assertThatThrownBy(() -> service.change(7L, new ChangePasswordRequest("wrong", "new-password")))
                .isInstanceOf(WrongPasswordException.class);
        // Over 72 bytes: BCrypt is not even asked (it would refuse such a password with an exception).
        String tooLong = "x".repeat(73);
        assertThatThrownBy(() -> service.change(7L, new ChangePasswordRequest(tooLong, "new-password")))
                .isInstanceOf(WrongPasswordException.class);
        verify(encoder, never()).matches(eq(tooLong), any());
        // A user without a password.
        user.setPasswordHash(null);
        assertThatThrownBy(() -> service.change(7L, new ChangePasswordRequest("any", "new-password")))
                .isInstanceOf(WrongPasswordException.class);

        assertThat(user.getTokenVersion()).isEqualTo(3);
        verifyNoInteractions(tokens, events);
    }

    @Test
    void toStringHidesSecrets() {
        List<Object> objects = List.of(
                new RegisterRequest("s3cret@example.test", "s3cret-password", "s3cret-captcha"),
                new LoginRequest("s3cret@example.test", "s3cret-password"),
                new ForgotPasswordRequest("s3cret@example.test", "s3cret-captcha"),
                new ResetPasswordRequest("s3cret-token", "s3cret-password"),
                new ChangePasswordRequest("s3cret-old", "s3cret-new"),
                new PasswordResetRequested(7L, "s3cret@example.test", "s3cret-token"),
                new PasswordChanged(7L, "s3cret@example.test"));

        assertThat(objects).allSatisfy(object -> assertThat(object.toString()).doesNotContain("s3cret"));
    }
}
