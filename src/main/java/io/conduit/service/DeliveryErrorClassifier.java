package io.conduit.service;

import org.springframework.web.client.RestClientResponseException;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.http.HttpTimeoutException;
import java.util.Set;

// Turns a delivery failure into a fixed category for execution_logs.error_message and the logs.
// Exception messages are never used: they can contain the target URL, header values or payload data.
public final class DeliveryErrorClassifier {

    public static final String SSRF_BLOCKED = "SSRF_BLOCKED";
    public static final String TIMEOUT = "TIMEOUT";
    public static final String CONNECTION_FAILED = "CONNECTION_FAILED";
    public static final String INTERNAL_ERROR = "INTERNAL_ERROR";
    // The category alone, without the status number (used as a metric tag).
    public static final String TARGET_HTTP_ERROR = "TARGET_HTTP_ERROR";
    // Every category this class can produce. ConduitMetrics builds its tag allow-list from this.
    public static final Set<String> CATEGORIES =
            Set.of(SSRF_BLOCKED, TIMEOUT, CONNECTION_FAILED, TARGET_HTTP_ERROR, INTERNAL_ERROR);
    private static final String TARGET_HTTP_ERROR_PREFIX = TARGET_HTTP_ERROR + " status=";
    // A cause chain can loop (A -> B -> A); stop after this many levels instead of spinning forever.
    private static final int MAX_CAUSE_DEPTH = 16;

    private DeliveryErrorClassifier() {
    }

    // The target answered, but not with 2xx (e.g. a 3xx, since redirects are disabled).
    public static String forStatus(int statusCode) {
        return TARGET_HTTP_ERROR_PREFIX + statusCode;
    }

    // Turns a stored error message back into its category: "TARGET_HTTP_ERROR status=503" becomes
    // "TARGET_HTTP_ERROR". The status number is dropped so a metric tag has only five possible values.
    // Anything this class did not produce counts as INTERNAL_ERROR.
    public static String categoryOf(String errorMessage) {
        if (errorMessage == null) {
            return INTERNAL_ERROR;
        }
        if (errorMessage.startsWith(TARGET_HTTP_ERROR_PREFIX)) {
            return TARGET_HTTP_ERROR;
        }
        return CATEGORIES.contains(errorMessage) ? errorMessage : INTERNAL_ERROR;
    }

    // Looks at the exception and its causes: RestClient wraps I/O errors (ResourceAccessException),
    // so the real reason is usually one or two levels down.
    // Two passes because timeouts are IOExceptions too: the whole chain is searched for the more
    // specific answers first, then for any I/O failure.
    public static String forException(Throwable failure) {
        int depth = 0;
        for (Throwable t = failure; t != null && depth < MAX_CAUSE_DEPTH; t = t.getCause(), depth++) {
            if (t instanceof RestClientResponseException response) {
                return forStatus(response.getStatusCode().value());
            }
            // HttpTimeoutException also covers HttpConnectTimeoutException (a subclass).
            if (t instanceof HttpTimeoutException || t instanceof SocketTimeoutException) {
                return TIMEOUT;
            }
        }
        depth = 0;
        for (Throwable t = failure; t != null && depth < MAX_CAUSE_DEPTH; t = t.getCause(), depth++) {
            // ConnectException, UnknownHostException, NoRouteToHostException, ... are all IOExceptions.
            if (t instanceof IOException) {
                return CONNECTION_FAILED;
            }
        }
        // Anything else is our own bug (template, sanitiser, formatter), not the target's fault.
        return INTERNAL_ERROR;
    }
}
