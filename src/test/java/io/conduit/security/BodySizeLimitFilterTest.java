package io.conduit.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import org.springframework.mock.web.MockHttpServletRequest;
import static org.junit.jupiter.api.Assertions.assertEquals;

class BodySizeLimitFilterTest {

    @Test
    void rejectsBodyOneByteOverLimit() throws Exception {
        BodySizeLimitFilter filter = new BodySizeLimitFilter(100);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/hooks/abc");
        request.setContent(new byte[101]); // 101 bytes, limit is 100
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(413, response.getStatus());
        assertEquals("Body too large", response.getContentAsString());
        assertEquals("text/plain;charset=UTF-8", response.getContentType());
        assertNull(chain.getRequest()); // controller must NOT be reached
    }

    @Test
    void acceptsBodyExactlyAtLimit() throws Exception {
        BodySizeLimitFilter filter = new BodySizeLimitFilter(100);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/hooks/abc");
        request.setContent(new byte[100]); // exactly 100 bytes, same as the limit
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(200, response.getStatus());
        assertNotNull(chain.getRequest()); // visitor reached the office
    }
    @Test
    void acceptsEmptyBody() throws Exception {
        BodySizeLimitFilter filter = new BodySizeLimitFilter(100);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/hooks/abc");
        request.setContent(new byte[0]); // empty parcel
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertEquals(200, response.getStatus());
        assertNotNull(chain.getRequest());
    }

    @Test
    void letsThroughRequestWithNoDeclaredSize_knownGap() throws Exception {
        BodySizeLimitFilter filter = new BodySizeLimitFilter(100);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/hooks/abc") {
            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };
        request.setContent(new byte[500]);
        request.addHeader("Transfer-Encoding", "chunked");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        // TODO slice 6b: this must become 413
        assertEquals(200, response.getStatus());
    }
    @Test
    void rejectsLyingBodyWithNoLabel() throws Exception {
        BodySizeLimitFilter filter = new BodySizeLimitFilter(100);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/hooks/abc") {
            @Override
            public long getContentLengthLong() {
                return -1;
            }
        };
        request.setContent(new byte[500]);
        MockHttpServletResponse response = new MockHttpServletResponse();

        // Acts like the controller: reads the whole body.
        jakarta.servlet.FilterChain readingChain =
                (req, res) -> req.getInputStream().readAllBytes();

        filter.doFilter(request, response, readingChain);

        assertEquals(413, response.getStatus());
        assertEquals("Body too large", response.getContentAsString());
    }
}