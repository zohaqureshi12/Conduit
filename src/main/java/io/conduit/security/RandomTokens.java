package io.conduit.security;

import java.security.SecureRandom;
import java.util.Base64;

// Unguessable tokens for endpoint tokens and API keys.
public final class RandomTokens {

    private static final int BYTES = 32; // 256 bits
    private static final SecureRandom RANDOM = new SecureRandom();
    // URL-safe alphabet (- and _) and no '=' padding, so the token can sit in a URL path.
    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();

    private RandomTokens() {
    }

    public static String generate() {
        byte[] bytes = new byte[BYTES];
        RANDOM.nextBytes(bytes);
        return ENCODER.encodeToString(bytes);
    }
}
