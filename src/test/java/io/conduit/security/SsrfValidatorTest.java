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

    // Ranges that Java's InetAddress helpers do not cover, plus the ones we rely on them for.
    @ParameterizedTest
    @ValueSource(strings = {
            "http://198.18.0.1",          // 198.18.0.0/15 benchmarking, first half
            "http://198.19.255.254",      // 198.18.0.0/15, second half
            "http://240.0.0.1",           // 240.0.0.0/4 reserved
            "http://255.255.255.255",     // broadcast
            "http://0.1.2.3",             // 0.0.0.0/8
            "http://100.127.255.254",     // 100.64.0.0/10 upper end
            "http://224.0.0.1",           // 224.0.0.0/4 multicast, lower end
            "http://239.255.255.250"      // 224.0.0.0/4 multicast, upper end
    })
    void blocksReservedIpv4Ranges(String url) {
        assertFalse(validator.isSafeUrl(url), url + " should be blocked");
    }

    // IPv6 addresses that carry an IPv4 address inside must be judged by that IPv4 address.
    @ParameterizedTest
    @ValueSource(strings = {
            "http://[::ffff:10.0.0.5]",          // IPv4-mapped, private
            "http://[::ffff:127.0.0.1]",         // IPv4-mapped, loopback
            "http://[::ffff:169.254.169.254]",   // IPv4-mapped, cloud metadata
            "http://[64:ff9b::10.0.0.5]",        // NAT64, private
            "http://[64:ff9b::7f00:1]",          // NAT64, 127.0.0.1
            "http://[64:ff9b::a9fe:a9fe]",       // NAT64, 169.254.169.254
            "http://[2002:0a00:0005::1]",        // 6to4, 10.0.0.5
            "http://[2002:7f00:0001::]",         // 6to4, 127.0.0.1
            "http://[2002:a9fe:a9fe::1]"         // 6to4, 169.254.169.254
    })
    void blocksIpv6WithPrivateEmbeddedIpv4(String url) {
        assertFalse(validator.isSafeUrl(url), url + " should be blocked");
    }

    // Just outside each new range, and IPv6 forms wrapping a public IPv4: must stay allowed,
    // so the new checks do not over-block. All are literals, so no DNS is needed.
    @ParameterizedTest
    @ValueSource(strings = {
            "http://198.17.255.255",
            "http://198.20.0.1",
            "http://223.255.255.254",           // just below 224.0.0.0/4
            "http://100.128.0.1",
            "http://[64:ff9b::101:101]",         // NAT64, 1.1.1.1
            "http://[2002:0101:0101::1]"         // 6to4, 1.1.1.1
    })
    void allowsPublicAddressesNextToBlockedRanges(String url) {
        assertTrue(validator.isSafeUrl(url), url + " should be allowed");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "ftp://1.1.1.1",
            "file:///etc/passwd",
            "gopher://1.1.1.1",
            "jar:file:///tmp/x.jar!/a.txt",
            "jar:https://1.1.1.1/x.jar!/a.txt",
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