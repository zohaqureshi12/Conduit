package io.conduit.security;

import io.conduit.repository.UserRepository;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;

// Rejects a JWT whose "tv" claim is not the user's current token_version, so changing a password can cancel
// every JWT issued before it. Costs one primary-key lookup per JWT request.
// Runs after the JwtDecoder, so a forged or expired token is refused without touching the database.
// Throws the same exception as a bad signature: Spring's usual 401 with an empty body.
public class TokenVersionJwtConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    private final UserRepository userRepository;
    private final Converter<Jwt, ? extends AbstractAuthenticationToken> delegate;

    // delegate: turns an accepted JWT into the caller's authentication.
    public TokenVersionJwtConverter(UserRepository userRepository,
                                    Converter<Jwt, ? extends AbstractAuthenticationToken> delegate) {
        this.userRepository = userRepository;
        this.delegate = delegate;
    }

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        // Empty when the user was deleted.
        Integer current = userRepository.findTokenVersionById(userId(jwt)).orElseThrow(this::rejected);
        if (!(jwt.getClaim(TokenIssuer.TOKEN_VERSION_CLAIM) instanceof Number version)
                || version.longValue() != current) {
            throw rejected();
        }
        return delegate.convert(jwt);
    }

    private Long userId(Jwt jwt) {
        try {
            return Long.valueOf(jwt.getSubject());
        } catch (NumberFormatException e) {
            // We only ever issue numeric subjects. (valueOf(null) lands here too.)
            throw rejected();
        }
    }

    private InvalidBearerTokenException rejected() {
        return new InvalidBearerTokenException("Token is no longer valid");
    }
}
