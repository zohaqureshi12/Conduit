package io.conduit.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ClientIpKeyTest {

    @Test
    void ipv4IsUnchanged() {
        assertThat(ClientIpKey.of("203.0.113.7")).isEqualTo("203.0.113.7");
    }

    @Test
    void fullIpv6BecomesItsSlash64() {
        assertThat(ClientIpKey.of("2001:0db8:0001:0002:0003:0004:0005:0006")).isEqualTo("2001:db8:1:2::/64");
    }

    @Test
    void compressedIpv6BecomesItsSlash64() {
        assertThat(ClientIpKey.of("2001:db8:1:2::5")).isEqualTo("2001:db8:1:2::/64");
        // The form Tomcat gives for ::1.
        assertThat(ClientIpKey.of("0:0:0:0:0:0:0:1")).isEqualTo("0:0:0:0::/64");
    }

    @Test
    void twoAddressesInTheSameSlash64ShareAKey() {
        assertThat(ClientIpKey.of("2001:db8:aa:bb:1111:2222:3333:4444"))
                .isEqualTo(ClientIpKey.of("2001:db8:aa:bb::9"));
    }

    @Test
    void addressesInDifferentSlash64sDoNot() {
        assertThat(ClientIpKey.of("2001:db8:aa:bb::1"))
                .isNotEqualTo(ClientIpKey.of("2001:db8:aa:bc::1"));
    }

    @Test
    void ipv4MappedIpv6CountsAsTheIpv4Address() {
        assertThat(ClientIpKey.of("::ffff:203.0.113.7")).isEqualTo("203.0.113.7");
    }

    @Test
    void anythingElseIsKeptAsItIs() {
        // Not a literal: no parsing (and so no DNS lookup), but still a stable key.
        assertThat(ClientIpKey.of("not-an-ip")).isEqualTo("not-an-ip");
        assertThat(ClientIpKey.of("1:2:zz::1")).isEqualTo("1:2:zz::1");
        assertThat(ClientIpKey.of(null)).isEqualTo("unknown");
        assertThat(ClientIpKey.of(" ")).isEqualTo("unknown");
    }
}
