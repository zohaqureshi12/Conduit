package io.conduit.logging;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

// Gives every request one id. The id goes into:
//   - the MDC ("requestId"), so every log line written during the request carries it,
//   - the X-Request-Id response header, so a caller can quote it,
//   - a request attribute, so the webhook code can use it as the executionUuid.
// Registered in FilterConfig to run before every other filter that can reject or log.
// Not a @Component: Boot would then also register it on its own, with default settings.
public class RequestIdFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-Request-Id";
    public static final String MDC_KEY = "requestId";
    // Request attributes are set only by server code, never by the client, so this is trustworthy.
    public static final String ATTRIBUTE = "io.conduit.requestId";

    // OncePerRequestFilter skips the /error pass by default. Tomcat runs that pass AFTER our
    // finally block below, so without this its log lines would have no requestId.
    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String requestId = existingOrNewId(request);

        // Before the chain: a later filter may reject the request and commit the response.
        // On the /error pass the header may already be there (or the response committed).
        if (!response.isCommitted() && !response.containsHeader(HEADER)) {
            response.setHeader(HEADER, requestId);
        }

        MDC.put(MDC_KEY, requestId);
        try {
            chain.doFilter(request, response);
        } finally {
            // Threads are reused for other requests: the id must not leak into them.
            MDC.remove(MDC_KEY);
        }
    }

    // The first pass creates the id; the /error pass of the same request finds it in the
    // attribute and reuses it, so one request never gets two ids.
    // Any X-Request-Id header the client sends is ignored: we never trust a client-chosen id.
    private static String existingOrNewId(HttpServletRequest request) {
        if (request.getAttribute(ATTRIBUTE) instanceof String existing) {
            return existing;
        }
        String id = UUID.randomUUID().toString();
        request.setAttribute(ATTRIBUTE, id);
        return id;
    }
}
