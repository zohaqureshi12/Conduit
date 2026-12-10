package io.conduit.security;

import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HmacVerifierTest {

    private static final String SECRET = "dev-secret-123";
    private static final byte[] BODY = "{\"msg\":\"hello\"}".getBytes(StandardCharsets.UTF_8);

    // Computes the signature independently, the way a sender (e.g. GitHub) would.
    private static String sign(String secret, byte[] body) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return "sha256=" + HexFormat.of().formatHex(mac.doFinal(body));
    }

    @Test
    void validSignaturePasses() throws Exception {
        assertTrue(HmacVerifier.verify(SECRET, BODY, sign(SECRET, BODY)));
    }

    @Test
    void missingHeaderFails() {
        assertFalse(HmacVerifier.verify(SECRET, BODY, null));
        assertFalse(HmacVerifier.verify(SECRET, BODY, ""));
    }

    @Test
    void wrongPrefixFails() throws Exception {
        String hex = sign(SECRET, BODY).substring("sha256=".length());

        assertFalse(HmacVerifier.verify(SECRET, BODY, hex));               // no prefix
        assertFalse(HmacVerifier.verify(SECRET, BODY, "sha1=" + hex));     // other algorithm
        assertFalse(HmacVerifier.verify(SECRET, BODY, "SHA256=" + hex));   // prefix is case-sensitive
    }

    @Test
    void malformedHexFails() {
        assertFalse(HmacVerifier.verify(SECRET, BODY, "sha256=" + "zz".repeat(32))); // not hex
        assertFalse(HmacVerifier.verify(SECRET, BODY, "sha256=" + "a".repeat(63)));  // odd length
    }

    @Test
    void wrongLengthFails() {
        // Valid hex, but 16 bytes instead of 32.
        assertFalse(HmacVerifier.verify(SECRET, BODY, "sha256=" + "ab".repeat(16)));
    }

    @Test
    void tamperedBodyFails() throws Exception {
        String signature = sign(SECRET, BODY);
        byte[] tampered = BODY.clone();
        tampered[tampered.length - 2] ^= 1; // flip one bit in one byte

        assertFalse(HmacVerifier.verify(SECRET, tampered, signature));
    }

    @Test
    void wrongSecretFails() throws Exception {
        assertFalse(HmacVerifier.verify(SECRET, BODY, sign("other-secret", BODY)));
    }

    @Test
    void uppercaseHexIsAccepted() throws Exception {
        // Same bytes, different letter case: we compare decoded bytes, so this must pass.
        String hex = sign(SECRET, BODY).substring("sha256=".length()).toUpperCase();

        assertTrue(HmacVerifier.verify(SECRET, BODY, "sha256=" + hex));
    }

    @Test
    void blankSecretNeverVerifies() throws Exception {
        assertFalse(HmacVerifier.verify("", BODY, sign("x", BODY)));
        assertFalse(HmacVerifier.verify("   ", BODY, sign("x", BODY)));
        assertFalse(HmacVerifier.verify(null, BODY, sign("x", BODY)));
    }
}
