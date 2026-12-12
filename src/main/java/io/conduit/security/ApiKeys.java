package io.conduit.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

// API key format and hashing. Only the hash is ever stored.
public final class ApiKeys {

    // A recognisable prefix lets people (and secret scanners) spot a leaked Conduit key.
    public static final String PREFIX = "cdt_";

    private ApiKeys() {
    }

    public static String generate() {
        return PREFIX + RandomTokens.generate();
    }

    // SHA-256, not BCrypt: the key is 256 random bits, so it cannot be guessed and a slow hash
    // adds nothing. A fast, unsalted hash also lets us find the user with one indexed lookup.
    public static String hash(String apiKey) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(sha256.digest(apiKey.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            // Every Java runtime must provide SHA-256.
            throw new IllegalStateException("SHA-256 not available");
        }
    }
}
