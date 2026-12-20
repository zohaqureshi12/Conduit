package io.conduit.controller;

import io.conduit.dto.ApiError;
import org.apache.logging.log4j.core.config.Configurator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.web.HttpRequestMethodNotSupportedException;

import java.net.URISyntaxException;
import java.net.URL;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// Plain JUnit: calls the advice directly. The order against the other advices is covered by the
// integration tests (their specific 400/404/409 answers still come back).
@ExtendWith(OutputCaptureExtension.class)
class UnhandledExceptionAdviceTest {

    private static final MockHttpServletRequest HOOK_REQUEST = new MockHttpServletRequest("POST", "/hooks/abc");
    private static final MockHttpServletRequest API_REQUEST = new MockHttpServletRequest("GET", "/api/workflows");

    private final UnhandledExceptionAdvice advice = new UnhandledExceptionAdvice();

    // No Spring context here, so load our real Log4j2 config (same reason as LogEncodingTest).
    @BeforeAll
    static void loadRealLoggingConfig() throws URISyntaxException {
        URL config = UnhandledExceptionAdviceTest.class.getResource("/log4j2-spring.xml");
        assertThat(config).isNotNull();
        Configurator.reconfigure(config.toURI());
    }

    @Test
    void unexpectedExceptionGivesFixed500AndLogsOnlyTheClassName(CapturedOutput output) throws Exception {
        ResponseEntity<?> response = advice.handle(
                new IllegalStateException("duplicate key (email)=(LEAK-EMAIL@example.test)"), HOOK_REQUEST);

        assertThat(response.getStatusCode().value()).isEqualTo(500);
        assertThat(response.getBody()).isEqualTo("Internal error");
        assertThat(response.getHeaders().getContentType()).isEqualTo(MediaType.TEXT_PLAIN);
        assertThat(output).contains("Unhandled exception: IllegalStateException");
        assertThat(output).doesNotContain("LEAK-EMAIL").doesNotContain("\tat ");
    }

    @Test
    void onApiTheSame500IsApiErrorJson(CapturedOutput output) throws Exception {
        ResponseEntity<?> response = advice.handle(
                new IllegalStateException("duplicate key (email)=(LEAK-EMAIL@example.test)"), API_REQUEST);

        assertThat(response.getStatusCode().value()).isEqualTo(500);
        assertThat(response.getBody()).isEqualTo(ApiError.of("internal_error", "Internal error"));
        assertThat(response.getHeaders().getContentType()).isEqualTo(MediaType.APPLICATION_JSON);
        assertThat(output).contains("Unhandled exception: IllegalStateException");
        assertThat(output).doesNotContain("LEAK-EMAIL").doesNotContain("\tat ");
    }

    @Test
    void springErrorResponseIsRethrownUnchanged(CapturedOutput output) {
        // ErrorResponse type: Spring's own resolver then answers 405 as before.
        var e = new HttpRequestMethodNotSupportedException("GET");

        assertThatThrownBy(() -> advice.handle(e, HOOK_REQUEST)).isSameAs(e);
        assertThat(output).doesNotContain("Unhandled exception");
    }

    @Test
    void accessDeniedIsRethrownUnchanged(CapturedOutput output) {
        // Spring Security's ExceptionTranslationFilter turns it into 403 (or 401 for anonymous).
        var e = new AccessDeniedException("denied");

        assertThatThrownBy(() -> advice.handle(e, HOOK_REQUEST)).isSameAs(e);
        assertThat(output).doesNotContain("Unhandled exception");
    }

    @Test
    void authenticationExceptionIsRethrownUnchanged(CapturedOutput output) {
        // BadCredentialsException is one AuthenticationException; the security chain answers 401.
        var e = new BadCredentialsException("bad");

        assertThatThrownBy(() -> advice.handle(e, HOOK_REQUEST)).isSameAs(e);
        assertThat(output).doesNotContain("Unhandled exception");
    }
}
