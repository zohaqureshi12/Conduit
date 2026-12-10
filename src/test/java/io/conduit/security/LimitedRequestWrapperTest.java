package io.conduit.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.junit.jupiter.api.Assertions.assertThrows;

class LimitedRequestWrapperTest {

    @Test
    void bodyStreamThrowsWhenOverLimit() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/hooks/abc");
        request.setContent(new byte[150]);

        LimitedRequestWrapper wrapper = new LimitedRequestWrapper(request, 100);

        assertThrows(BodyTooLargeException.class,
                () -> wrapper.getInputStream().readAllBytes());
    }
}