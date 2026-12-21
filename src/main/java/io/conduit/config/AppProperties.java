package io.conduit.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.net.URISyntaxException;

// General app settings (conduit.app.*). baseUrl is where the web pages live; links in emails start with it.
// It comes from configuration, never from the request's Host header, which a caller can fake.
@ConfigurationProperties(prefix = "conduit.app")
public record AppProperties(String baseUrl) {

    public AppProperties {
        if (!isHttpUrl(baseUrl)) {
            throw new IllegalStateException(
                    "conduit.app.base-url (env APP_BASE_URL) must be an http(s) URL without user info, query or fragment");
        }
        // Without this, "https://example.com/" would give links with a double slash.
        baseUrl = baseUrl.replaceAll("/+$", "");
    }

    private static boolean isHttpUrl(String value) {
        if (value == null) {
            return false;
        }
        try {
            URI uri = new URI(value);
            return ("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))
                    && uri.getHost() != null
                    && uri.getRawUserInfo() == null
                    && uri.getRawQuery() == null
                    && uri.getRawFragment() == null;
        } catch (URISyntaxException e) {
            return false;
        }
    }
}
