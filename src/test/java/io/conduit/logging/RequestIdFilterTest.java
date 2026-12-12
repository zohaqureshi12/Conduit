package io.conduit.logging;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// Unit test: no Spring context, no server. Spring's mock request/response stand in for Tomcat's.
class RequestIdFilterTest {

    private static final String UUID_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

    private final RequestIdFilter filter = new RequestIdFilter();
    private final MockHttpServletRequest request = new MockHttpServletRequest("POST", "/hooks/abc");
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @AfterEach
    void mdcIsAlwaysCleanAfterwards() {
        assertThat(MDC.get(RequestIdFilter.MDC_KEY)).isNull();
    }

    @Test
    void setsHeaderAndAttributeToTheSameNewUuid() throws Exception {
        filter.doFilter(request, response, (req, res) -> { });

        String header = response.getHeader(RequestIdFilter.HEADER);
        assertThat(header).matches(UUID_PATTERN);
        assertThat(request.getAttribute(RequestIdFilter.ATTRIBUTE)).isEqualTo(header);
    }

    @Test
    void mdcHoldsTheIdWhileTheChainRuns() throws Exception {
        AtomicReference<String> seenInChain = new AtomicReference<>();
        AtomicReference<String> headerInChain = new AtomicReference<>();

        filter.doFilter(request, response, (req, res) -> {
            seenInChain.set(MDC.get(RequestIdFilter.MDC_KEY));
            // Proves the header is set BEFORE the chain runs, not after.
            headerInChain.set(response.getHeader(RequestIdFilter.HEADER));
        });

        assertThat(seenInChain.get()).isEqualTo(response.getHeader(RequestIdFilter.HEADER));
        assertThat(headerInChain.get()).isEqualTo(seenInChain.get());
        assertThat(MDC.get(RequestIdFilter.MDC_KEY)).isNull();
    }

    @Test
    void mdcIsClearedEvenWhenTheChainThrows() {
        FilterChain failing = (req, res) -> {
            throw new ServletException("downstream failure");
        };

        assertThatThrownBy(() -> filter.doFilter(request, response, failing)).isInstanceOf(ServletException.class);

        assertThat(MDC.get(RequestIdFilter.MDC_KEY)).isNull();
        assertThat(response.getHeader(RequestIdFilter.HEADER)).matches(UUID_PATTERN);
    }

    @Test
    void incomingRequestIdHeaderIsIgnored() throws Exception {
        request.addHeader(RequestIdFilter.HEADER, "attacker-chosen-id");
        AtomicReference<String> seenInChain = new AtomicReference<>();

        filter.doFilter(request, response, (req, res) -> seenInChain.set(MDC.get(RequestIdFilter.MDC_KEY)));

        assertThat(response.getHeader(RequestIdFilter.HEADER)).matches(UUID_PATTERN).isNotEqualTo("attacker-chosen-id");
        assertThat(seenInChain.get()).isNotEqualTo("attacker-chosen-id");
        assertThat(request.getAttribute(RequestIdFilter.ATTRIBUTE)).isNotEqualTo("attacker-chosen-id");
    }

    @Test
    void errorPassReusesTheIdAndAddsNoSecondHeader() throws Exception {
        filter.doFilter(request, response, (req, res) -> { });
        String firstId = response.getHeader(RequestIdFilter.HEADER);

        // Tomcat's /error pass: same request object (attribute still set), ERROR dispatch type.
        request.setDispatcherType(DispatcherType.ERROR);
        AtomicReference<String> seenInErrorPass = new AtomicReference<>();
        filter.doFilter(request, response, (req, res) -> seenInErrorPass.set(MDC.get(RequestIdFilter.MDC_KEY)));

        assertThat(seenInErrorPass.get()).isEqualTo(firstId);
        assertThat(response.getHeaders(RequestIdFilter.HEADER)).containsExactly(firstId);
        assertThat(request.getAttribute(RequestIdFilter.ATTRIBUTE)).isEqualTo(firstId);
    }

    @Test
    void errorPassPutsHeaderBackIfTheResponseWasReset() throws Exception {
        filter.doFilter(request, response, (req, res) -> { });
        String firstId = response.getHeader(RequestIdFilter.HEADER);
        response.reset(); // e.g. the response was reset before the /error page

        request.setDispatcherType(DispatcherType.ERROR);
        filter.doFilter(request, response, (req, res) -> { });

        assertThat(response.getHeaders(RequestIdFilter.HEADER)).containsExactly(firstId);
    }
}
