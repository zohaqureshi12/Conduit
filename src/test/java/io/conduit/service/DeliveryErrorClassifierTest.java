package io.conduit.service;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.HttpServerErrorException;
import org.springframework.web.client.ResourceAccessException;

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

// Every delivery failure must end as one fixed category, never as exception text.
class DeliveryErrorClassifierTest {

    // RestClient wraps I/O errors like this; its message names the target URL (a secret).
    private static ResourceAccessException wrapped(IOException cause) {
        return new ResourceAccessException("I/O error on POST request for \"http://LEAK-URL.example/x\"", cause);
    }

    @Test
    void readTimeoutIsTimeout() {
        assertThat(DeliveryErrorClassifier.forException(wrapped(new HttpTimeoutException("request timed out"))))
                .isEqualTo("TIMEOUT");
    }

    @Test
    void connectTimeoutIsTimeout() {
        assertThat(DeliveryErrorClassifier.forException(wrapped(new HttpConnectTimeoutException("connect timed out"))))
                .isEqualTo("TIMEOUT");
    }

    @Test
    void socketTimeoutIsTimeout() {
        assertThat(DeliveryErrorClassifier.forException(wrapped(new SocketTimeoutException("Read timed out"))))
                .isEqualTo("TIMEOUT");
    }

    @Test
    void timeoutDeeperInTheChainStillWinsOverIoException() {
        IOException outer = new IOException("outer", new SocketTimeoutException("inner"));
        assertThat(DeliveryErrorClassifier.forException(wrapped(outer))).isEqualTo("TIMEOUT");
    }

    @Test
    void refusedConnectionIsConnectionFailed() {
        assertThat(DeliveryErrorClassifier.forException(wrapped(new ConnectException("Connection refused"))))
                .isEqualTo("CONNECTION_FAILED");
    }

    @Test
    void unknownHostIsConnectionFailed() {
        assertThat(DeliveryErrorClassifier.forException(wrapped(new UnknownHostException("LEAK-URL.example"))))
                .isEqualTo("CONNECTION_FAILED");
    }

    @Test
    void anyOtherIoExceptionIsConnectionFailed() {
        assertThat(DeliveryErrorClassifier.forException(wrapped(new IOException("stream closed"))))
                .isEqualTo("CONNECTION_FAILED");
    }

    @Test
    void httpErrorResponseKeepsOnlyTheStatusCode() {
        assertThat(DeliveryErrorClassifier.forException(new HttpServerErrorException(HttpStatus.SERVICE_UNAVAILABLE)))
                .isEqualTo("TARGET_HTTP_ERROR status=503");
        assertThat(DeliveryErrorClassifier.forException(new HttpClientErrorException(HttpStatus.NOT_FOUND)))
                .isEqualTo("TARGET_HTTP_ERROR status=404");
    }

    @Test
    void forStatusFormatsTheCode() {
        assertThat(DeliveryErrorClassifier.forStatus(302)).isEqualTo("TARGET_HTTP_ERROR status=302");
    }

    @Test
    void ourOwnBugIsInternalError() {
        assertThat(DeliveryErrorClassifier.forException(new IllegalStateException("template LEAK-PAYLOAD")))
                .isEqualTo("INTERNAL_ERROR");
    }

    @Test
    void ssrfConstant() {
        assertThat(DeliveryErrorClassifier.SSRF_BLOCKED).isEqualTo("SSRF_BLOCKED");
    }

    @Test
    void loopingCauseChainEndsInsteadOfSpinning() {
        RuntimeException a = new RuntimeException("a");
        RuntimeException b = new RuntimeException("b", a);
        a.initCause(b); // a -> b -> a -> ...

        assertThat(DeliveryErrorClassifier.forException(a)).isEqualTo("INTERNAL_ERROR");
    }

    @Test
    void categoryOfDropsTheStatusNumber() {
        assertThat(DeliveryErrorClassifier.categoryOf("TARGET_HTTP_ERROR status=503")).isEqualTo("TARGET_HTTP_ERROR");
        assertThat(DeliveryErrorClassifier.categoryOf(DeliveryErrorClassifier.forStatus(302)))
                .isEqualTo("TARGET_HTTP_ERROR");
    }

    @Test
    void categoryOfKeepsTheOtherCategories() {
        for (String category : List.of("SSRF_BLOCKED", "TIMEOUT", "CONNECTION_FAILED", "INTERNAL_ERROR")) {
            assertThat(DeliveryErrorClassifier.categoryOf(category)).isEqualTo(category);
        }
    }

    @Test
    void categoryOfTurnsAnythingElseIntoInternalError() {
        assertThat(DeliveryErrorClassifier.categoryOf(null)).isEqualTo("INTERNAL_ERROR");
        assertThat(DeliveryErrorClassifier.categoryOf("")).isEqualTo("INTERNAL_ERROR");
        assertThat(DeliveryErrorClassifier.categoryOf("http://LEAK-URL.example/x")).isEqualTo("INTERNAL_ERROR");
        // The bare category without " status=" is not something forStatus produces.
        assertThat(DeliveryErrorClassifier.categoryOf("TARGET_HTTP_ERROR status")).isEqualTo("INTERNAL_ERROR");
    }

    @Test
    void categoriesListsExactlyTheFive() {
        assertThat(DeliveryErrorClassifier.CATEGORIES).containsExactlyInAnyOrder(
                "SSRF_BLOCKED", "TIMEOUT", "CONNECTION_FAILED", "TARGET_HTTP_ERROR", "INTERNAL_ERROR");
    }

    @Test
    void resultNeverContainsExceptionText() {
        String category = DeliveryErrorClassifier.forException(wrapped(new ConnectException("LEAK-URL.example")));
        assertThat(category).doesNotContain("LEAK").doesNotContain("Exception");
    }
}
