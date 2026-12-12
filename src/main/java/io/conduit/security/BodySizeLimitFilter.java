package io.conduit.security;

import io.conduit.logging.RequestIdFilter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;


import java.io.IOException;

public class BodySizeLimitFilter extends OncePerRequestFilter {

    private final long maxBytes;

    public BodySizeLimitFilter(long maxBytes) {
        this.maxBytes = maxBytes;
    }


    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {

        if (request.getContentLengthLong() > maxBytes) {
            reject(response);
            return;
        }

        try {
            chain.doFilter(new LimitedRequestWrapper(request, maxBytes), response);
        } catch (BodyTooLargeException e) {
            reject(response);
        }
    }

    // Same status and body as BodyTooLargeAdvice, so both 413 paths look identical to the caller.
    private static void reject(HttpServletResponse response) throws IOException {
        if (response.isCommitted()) {
            return; // headers already sent; nothing more we can change
        }
        // reset() also deletes every header, including the X-Request-Id set by RequestIdFilter.
        // Keep that one so the 413 can still be matched to its log lines.
        String requestId = response.getHeader(RequestIdFilter.HEADER);
        response.reset(); // drop anything half-written by the code downstream
        if (requestId != null) {
            response.setHeader(RequestIdFilter.HEADER, requestId);
        }
        response.setStatus(413);
        response.setContentType("text/plain;charset=UTF-8");
        response.getWriter().write("Body too large");
    }
}