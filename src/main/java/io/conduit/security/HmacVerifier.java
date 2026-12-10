package io.conduit.security;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.HexFormat;

/**
 * Checks GitHub-style signatures: header "X-Hub-Signature-256: sha256=<hex>",
 * where hex is HMAC-SHA256(secret, raw body bytes).
 * Plain JDK only (no Spring), so it can be unit-tested directly.
 */
public final class HmacVerifier {

    public static final String HEADER_NAME = "X-Hub-Signature-256";

    private static final String PREFIX = "sha256=";      // matched case-sensitively
    private static final String ALGORITHM = "HmacSHA256";
    private static final int SIGNATURE_LENGTH_BYTES = 32; // SHA-256 output size

    private HmacVerifier() {
    }

    /**
     * Returns true only if the header holds a valid signature of body under secret.
     * Every failure (missing header, wrong prefix, bad hex, wrong length, mismatch)
     * returns false, so callers cannot tell which check failed.
     */
    public static boolean verify(String secret, byte[] body, String signatureHeader) {
        // Callers skip the check for a blank secret; refusing here too means a
        // blank secret can never become an (empty, guessable) HMAC key.
        if (secret == null || secret.isBlank() || body == null || signatureHeader == null) {
            return false;
        }
        if (!signatureHeader.startsWith(PREFIX)) {
            return false;
        }

        byte[] received;
        try {
            // parseHex accepts upper- and lowercase; we compare bytes, so case does not matter.
            received = HexFormat.of().parseHex(signatureHeader.substring(PREFIX.length()));
        } catch (IllegalArgumentException e) {
            return false; // non-hex character or odd number of characters
        }
        if (received.length != SIGNATURE_LENGTH_BYTES) {
            return false;
        }

        byte[] expected = computeHmac(secret, body);
        // Constant-time: the time taken does not reveal how many leading bytes matched.
        return MessageDigest.isEqual(expected, received);
    }

    private static byte[] computeHmac(String secret, byte[] body) {
        try {
            // A new Mac per call, because Mac objects are not thread-safe.
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), ALGORITHM));
            return mac.doFinal(body);
        } catch (GeneralSecurityException e) {
            // Every JDK must support HmacSHA256, so this means a broken runtime.
            throw new IllegalStateException("HmacSHA256 not available");
        }
    }
}
