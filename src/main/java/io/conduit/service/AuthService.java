package io.conduit.service;

import io.conduit.dto.ApiKeyResponse;
import io.conduit.dto.LoginRequest;
import io.conduit.dto.RegisterRequest;
import io.conduit.dto.RegisterResponse;
import io.conduit.dto.TokenResponse;
import io.conduit.dto.UserResponse;
import io.conduit.entity.User;
import io.conduit.exception.EmailTakenException;
import io.conduit.exception.InvalidCredentialsException;
import io.conduit.exception.InvalidTokenException;
import org.hibernate.exception.ConstraintViolationException;
import io.conduit.repository.UserRepository;
import io.conduit.security.ApiKeys;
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
    private static final String EMAIL_UNIQUE_CONSTRAINT = "users_email_key";

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final TokenIssuer tokenIssuer;
    private final EmailVerificationService emailVerificationService;
    // A real BCrypt hash with the same cost, compared against when the email is unknown,
    // so "no such user" takes about as long as "wrong password".
    private final String dummyHash;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder, TokenIssuer tokenIssuer,
                       EmailVerificationService emailVerificationService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.tokenIssuer = tokenIssuer;
        this.emailVerificationService = emailVerificationService;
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
            // Only the email UNIQUE constraint means "taken"; any other violation is a real bug.
            if (isEmailUniqueViolation(e)) {
                throw new EmailTakenException();
            }
            throw e;
        }
        // Same transaction as the insert; the email itself goes out only after the commit.
        emailVerificationService.start(user);
        return new RegisterResponse(user.getId(), user.getEmail());
    }

    @Transactional(readOnly = true)
    public UserResponse me(Long userId) {
        return userRepository.findById(userId)
                .map(user -> new UserResponse(user.getId(), user.getEmail(),
                        user.getEmailVerifiedAt() != null))
                // A valid token for a deleted user must not work.
                .orElseThrow(InvalidTokenException::new);
    }

    // Returns the plain key ONCE; only its SHA-256 hash is stored, so it can never be shown again.
    // A user has at most one key: a new one replaces (and so invalidates) the old one.
    @Transactional
    public ApiKeyResponse createApiKey(Long userId) {
        User user = userRepository.findById(userId).orElseThrow(InvalidTokenException::new);
        String apiKey = ApiKeys.generate();
        user.setApiKeyHash(ApiKeys.hash(apiKey));
        return new ApiKeyResponse(apiKey);
    }

    @Transactional
    public void revokeApiKey(Long userId) {
        User user = userRepository.findById(userId).orElseThrow(InvalidTokenException::new);
        user.setApiKeyHash(null);
    }

    // Postgres names the constraint from UNIQUE on users(email) in V1 "users_email_key".
    private static boolean isEmailUniqueViolation(DataIntegrityViolationException e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof ConstraintViolationException cve) {
                return EMAIL_UNIQUE_CONSTRAINT.equalsIgnoreCase(cve.getConstraintName());
            }
        }
        return false;
    }

    @Transactional(readOnly = true)
    public TokenResponse login(LoginRequest request) {
        if (exceedsBcryptLimit(request.password())) {
            throw new InvalidCredentialsException();
        }
        Optional<User> user = userRepository.findByEmail(normalise(request.email()));
        // Users created without a password (e.g. future OAuth users) cannot log in this way.
        String hash = user.map(User::getPasswordHash).orElse(null);
        boolean matches = passwordEncoder.matches(request.password(), hash != null ? hash : dummyHash);
        if (hash == null || !matches) {
            throw new InvalidCredentialsException();
        }
        return TokenResponse.bearer(tokenIssuer.issue(user.get()), tokenIssuer.ttlSeconds());
    }

    // Over BCrypt's byte limit can never match a stored password; reject before hashing.
    private static boolean exceedsBcryptLimit(String password) {
        return password.getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES;
    }

    // hash is null for users without a password (e.g. future OAuth users): nothing matches.
    static boolean passwordMatches(PasswordEncoder encoder, String password, String hash) {
        return hash != null && !exceedsBcryptLimit(password) && encoder.matches(password, hash);
    }

    // Postgres UNIQUE is case-sensitive (unlike MySQL's default collation), so we store one canonical form.
    static String normalise(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
