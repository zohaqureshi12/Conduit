package io.conduit.security;

import io.conduit.exception.CaptchaFailedException;
import io.conduit.exception.CaptchaUnavailableException;
import io.conduit.metrics.ConduitMetrics;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.apache.logging.log4j.core.config.Configurator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.json.JsonMapper;

import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

// Unit test: no Spring context. MockRestServiceServer stands in for Cloudflare, so nothing leaves the
// machine. The real 3 s / 5 s timeouts are not exercised here (same as for the delivery client).
@ExtendWith(OutputCaptureExtension.class)
class TurnstileVerifierTest {

    private static final String URL_TEXT = "https://siteverify.test/turnstile/v0/siteverify";
    private static final String IP = "203.0.113.55";

    // Unique markers: if one appears in the output, it leaked.
    private final String secret = "LEAKSECRET" + UUID.randomUUID();
    private final String token = "LEAKTOKEN" + UUID.randomUUID();

    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer cloudflare = MockRestServiceServer.bindTo(builder).build();
    private final TurnstileVerifier verifier = verifier(secret, new MockEnvironment());

    // No Spring context here, so load our real Log4j2 config (same reason as LogEncodingTest).
    @BeforeAll
    static void loadRealLoggingConfig() throws URISyntaxException {
        URL config = TurnstileVerifierTest.class.getResource("/log4j2-spring.xml");
        assertThat(config).isNotNull();
        Configurator.reconfigure(config.toURI());
    }

    private TurnstileVerifier verifier(String secretKey, MockEnvironment environment) {
        return new TurnstileVerifier(new TurnstileProperties(secretKey, URI.create(URL_TEXT)), environment,
                builder.build(), JsonMapper.builder().build(), new ConduitMetrics(registry));
    }

    private static MockEnvironment profiles(String... profiles) {
        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles(profiles);
        return environment;
    }

    private void cloudflareAnswers(String json) {
        cloudflare.expect(requestTo(URL_TEXT)).andExpect(method(HttpMethod.POST))
                .andRespond(withSuccess(json, MediaType.APPLICATION_JSON));
    }

    private double count(String result) {
        return registry.get(ConduitMetrics.CAPTCHA_VERIFICATIONS).tag(ConduitMetrics.TAG_RESULT, result).counter().count();
    }

    private void assertNothingSecretLogged(CapturedOutput output) {
        assertThat(output.getAll())
                .contains("Turnstile verification result=")
                .doesNotContain(secret)
                .doesNotContain(token)
                .doesNotContain(IP);
    }

    // ---- outcomes --------------------------------------------------------------------------------

    @Test
    void passSendsSecretTokenAndIpAsAForm(CapturedOutput output) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("secret", secret);
        form.add("response", token);
        form.add("remoteip", IP);
        cloudflare.expect(requestTo(URL_TEXT))
                .andExpect(method(HttpMethod.POST))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_FORM_URLENCODED))
                .andExpect(content().formData(form))
                .andRespond(withSuccess("{\"success\":true,\"error-codes\":[],\"hostname\":\"example.com\"}",
                        MediaType.APPLICATION_JSON));

        assertThatCode(() -> verifier.verify(token, IP)).doesNotThrowAnyException();

        cloudflare.verify();
        assertThat(output.getAll()).contains("Turnstile verification result=pass");
        assertThat(count("PASS")).isEqualTo(1.0);
        assertNothingSecretLogged(output);
    }

    @Test
    void rejectedTokenIsCaptchaFailedWithTheCodesLogged(CapturedOutput output) {
        cloudflareAnswers("{\"success\":false,\"error-codes\":[\"invalid-input-response\",\"timeout-or-duplicate\"]}");

        assertThatThrownBy(() -> verifier.verify(token, IP)).isInstanceOf(CaptchaFailedException.class);

        assertThat(output.getAll())
                .contains("Turnstile verification result=fail codes=[invalid-input-response, timeout-or-duplicate]");
        assertThat(count("FAIL")).isEqualTo(1.0);
        assertNothingSecretLogged(output);
    }

    @ParameterizedTest
    @ValueSource(strings = {"missing-input-secret", "invalid-input-secret", "bad-request", "internal-error"})
    void errorsTheUserCannotFixAreUnavailable(String code, CapturedOutput output) {
        cloudflareAnswers("{\"success\":false,\"error-codes\":[\"" + code + "\"]}");

        assertThatThrownBy(() -> verifier.verify(token, IP)).isInstanceOf(CaptchaUnavailableException.class);

        assertThat(output.getAll()).contains("result=error reason=cloudflare codes=[" + code + "]");
        assertThat(count("ERROR")).isEqualTo(1.0);
        assertThat(count("FAIL")).isZero();
        assertNothingSecretLogged(output);
    }

    @Test
    void timeoutIsUnavailable(CapturedOutput output) {
        cloudflare.expect(requestTo(URL_TEXT)).andRespond(request -> {
            throw new SocketTimeoutException("Read timed out");
        });

        assertThatThrownBy(() -> verifier.verify(token, IP)).isInstanceOf(CaptchaUnavailableException.class);

        assertThat(output.getAll()).contains("Turnstile verification result=error reason=TIMEOUT");
        assertThat(count("ERROR")).isEqualTo(1.0);
        assertNothingSecretLogged(output);
    }

    @Test
    void serverErrorIsUnavailable(CapturedOutput output) {
        cloudflare.expect(requestTo(URL_TEXT)).andRespond(withServerError());

        assertThatThrownBy(() -> verifier.verify(token, IP)).isInstanceOf(CaptchaUnavailableException.class);

        assertThat(output.getAll()).contains("result=error reason=TARGET_HTTP_ERROR status=500");
        assertNothingSecretLogged(output);
    }

    @Test
    void invalidJsonIsUnavailable(CapturedOutput output) {
        cloudflareAnswers("<html>not json</html>");

        assertThatThrownBy(() -> verifier.verify(token, IP)).isInstanceOf(CaptchaUnavailableException.class);

        assertThat(output.getAll()).contains("result=error reason=unparseable");
        assertNothingSecretLogged(output);
    }

    @Test
    void jsonWithoutSuccessIsUnavailableNotFailed(CapturedOutput output) {
        cloudflareAnswers("{\"error-codes\":[]}");

        assertThatThrownBy(() -> verifier.verify(token, IP)).isInstanceOf(CaptchaUnavailableException.class);

        assertThat(count("FAIL")).isZero();
        assertNothingSecretLogged(output);
    }

    @Test
    void oddErrorCodesAreNotLogged(CapturedOutput output) {
        cloudflareAnswers("{\"success\":false,\"error-codes\":[\"Injected Code\",\"invalid-input-response\"]}");

        assertThatThrownBy(() -> verifier.verify(token, IP)).isInstanceOf(CaptchaFailedException.class);

        assertThat(output.getAll())
                .contains("result=fail codes=[invalid-input-response]")
                .doesNotContain("Injected Code");
    }

    // ---- test keys and the prod profile ----------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = {
            "1x0000000000000000000000000000000AA",
            "2x0000000000000000000000000000000AA",
            "3x0000000000000000000000000000000AA"
    })
    void testSecretIsRefusedWithTheProdProfile(String testSecret) {
        assertThatThrownBy(() -> verifier(testSecret, profiles("prod")))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("prod profile")
                .message().doesNotContain(testSecret);
    }

    @Test
    void testSecretIsAllowedWithoutTheProdProfile() {
        assertThatCode(() -> verifier("1x0000000000000000000000000000000AA", profiles("dev")))
                .doesNotThrowAnyException();
    }

    @Test
    void realLookingSecretIsAllowedWithTheProdProfile() {
        assertThatCode(() -> verifier("0x4AAAAAAA-not-a-test-key", profiles("prod")))
                .doesNotThrowAnyException();
    }

    @Test
    void blankSecretIsRefused() {
        assertThatThrownBy(() -> new TurnstileProperties("  ", URI.create(URL_TEXT)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("TURNSTILE_SECRET_KEY");
    }

    @Test
    void propertiesNeverPrintTheSecret() {
        assertThat(new TurnstileProperties(secret, URI.create(URL_TEXT)).toString()).doesNotContain(secret);
    }
}
