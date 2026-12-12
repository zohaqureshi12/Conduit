package io.conduit.service;

import io.conduit.dto.LoginRequest;
import io.conduit.dto.RegisterRequest;
import io.conduit.dto.RegisterResponse;
import io.conduit.dto.TokenResponse;
import io.conduit.entity.User;
import io.conduit.exception.EmailTakenException;
import io.conduit.exception.InvalidCredentialsException;
import io.conduit.repository.UserRepository;
import io.conduit.security.TokenIssuer;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;

@Service
public class AuthService {

    private static final int BCRYPT_MAX_BYTES = 72;

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final TokenIssuer tokenIssuer;
    // A real BCrypt hash with the same cost, compared against when the email is unknown,
    // so "no such user" takes about as long as "wrong password".
    private final String dummyHash;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder, TokenIssuer tokenIssuer) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenIssuer = tokenIssuer;
        this.dummyHash = passwordEncoder.encode("timing-equaliser-not-a-real-password");
    }

    @Transactional
    public RegisterResponse register(RegisterRequest request) {
        String email = normalise(request.email());
        if (userRepository.existsByEmail(email)) {
            throw new EmailTakenException();
        }
        User user = User.builder()
                .email(email)
                .passwordHash(passwordEncoder.encode(request.password()))
                .build();
        try {
            // saveAndFlush so a race with a parallel register hits the UNIQUE constraint here.
            user = userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException e) {
            throw new EmailTakenException();
        }
        return new RegisterResponse(user.getId(), user.getEmail());
    }

    @Transactional(readOnly = true)
    public TokenResponse login(LoginRequest request) {
        // Over BCrypt's byte limit can never match a stored password; reject before hashing.
        if (request.password().getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
            throw new InvalidCredentialsException();
        }
        Optional<User> user = userRepository.findByEmail(normalise(request.email()));
        // Users created without a password (e.g. future OAuth users) cannot log in this way.
        String hash = user.map(User::getPasswordHash).orElse(null);
        boolean matches = passwordEncoder.matches(request.password(), hash != null ? hash : dummyHash);
        if (hash == null || !matches) {
            throw new InvalidCredentialsException();
        }
        return TokenResponse.bearer(tokenIssuer.issue(user.get().getId()), tokenIssuer.ttlSeconds());
    }

    // Postgres UNIQUE is case-sensitive (unlike MySQL's default collation), so we store one canonical form.
    private static String normalise(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
