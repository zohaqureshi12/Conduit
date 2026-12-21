package io.conduit.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AppPropertiesTest {

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:3000", "https://conduit.example", "https://example.com/app"})
    void acceptsHttpUrls(String url) {
        assertThat(new AppProperties(url).baseUrl()).isEqualTo(url);
    }

    @Test
    void dropsTrailingSlash() {
        assertThat(new AppProperties("https://conduit.example/").baseUrl()).isEqualTo("https://conduit.example");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "conduit.example", "ftp://conduit.example", "javascript:alert(1)", "http://",
            "https:///verify", "https://user:pw@conduit.example", "https://conduit.example?a=b",
            "https://conduit.example#top", "https://bad host"})
    void rejectsAnythingElse(String url) {
        assertThatThrownBy(() -> new AppProperties(url))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("APP_BASE_URL");
    }
}
