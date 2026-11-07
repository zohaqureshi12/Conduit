package io.conduit.security;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SsrfValidatorTest {

    private final SsrfValidator validator = new SsrfValidator();

    @ParameterizedTest
    @ValueSource(strings = {
            "http://localhost",
            "http://127.0.0.1",
            "http://10.0.0.5",
            "http://192.168.1.10",
            "http://172.16.0.1",
            "http://169.254.169.254",
            "http://0.0.0.0",
            "http://100.64.0.1",
            "http://[::1]",
            "http://[fd00::1]"
    })
    void blocksInternalAddresses(String url) {
        assertFalse(validator.isSafeUrl(url), url + " should be blocked");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "ftp://1.1.1.1",
            "file:///etc/passwd",
            "gopher://1.1.1.1",
            "https://user:pass@1.1.1.1",
            "not a url",
            "",
            "http://"
    })
    void blocksBadSchemesAndMalformedUrls(String url) {
        assertFalse(validator.isSafeUrl(url), url + " should be blocked");
    }

    @Test
    void allowsPublicAddress() {
        assertTrue(validator.isSafeUrl("https://1.1.1.1"));
    }
}