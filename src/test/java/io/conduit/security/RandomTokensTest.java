package io.conduit.security;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class RandomTokensTest {

    @Test
    void tokenIs43UrlSafeCharactersWithoutPadding() {
        String token = RandomTokens.generate();

        // 32 bytes -> ceil(32 * 4 / 3) = 43 Base64 characters when padding is dropped.
        assertThat(token).hasSize(43).matches("[A-Za-z0-9_-]{43}").doesNotContain("=");
    }

    @Test
    void tokensDoNotRepeat() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            assertThat(seen.add(RandomTokens.generate())).isTrue();
        }
    }
}
