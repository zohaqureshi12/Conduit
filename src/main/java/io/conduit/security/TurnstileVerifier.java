package io.conduit.security;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import io.conduit.exception.CaptchaFailedException;
import io.conduit.exception.CaptchaUnavailableException;
import io.conduit.metrics.ConduitMetrics;
import io.conduit.service.DeliveryErrorClassifier;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.env.Environment;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

// Checks a Cloudflare Turnstile token with Cloudflare's siteverify API (used by POST /api/auth/register
// and /forgot-password).
// Returns normally on success; otherwise throws CaptchaFailedException (400) or, when the check could
// not be completed, CaptchaUnavailableException (503: fail closed, nobody gets through without a check).
// The URL is fixed configuration, not user input, so the SSRF guard is not involved.
// Writes exactly one log line per verification. Never logs the token, the secret or the IP.
@Slf4j
@Component
public class TurnstileVerifier {

    // success=false for a reason the user cannot fix by retrying: our secret is missing or wrong,
    // our request was malformed, or Cloudflare had an internal error. Treated as "unavailable".
    private static final Set<String> SERVER_SIDE_ERRORS =
            Set.of("missing-input-secret", "invalid-input-secret", "bad-request", "internal-error");
    // Cloudflare's test secret keys always pass, always fail or always say "already spent".
    private static final List<String> TEST_SECRET_PREFIXES = List.of("1x0000", "2x0000", "3x0000");
    // Error codes come from an outside response: only plain codes are logged, and only a few.
    private static final Pattern LOGGABLE_CODE = Pattern.compile("[a-z-]{1,40}");
    private static final int MAX_LOGGED_CODES = 5;

    private final TurnstileProperties properties;
    private final RestClient restClient;
    private final ObjectMapper objectMapper;
    private final ConduitMetrics metrics;

    @Autowired
    public TurnstileVerifier(TurnstileProperties properties, Environment environment,
                             ObjectMapper objectMapper, ConduitMetrics metrics) {
        this(properties, environment, buildRestClient(), objectMapper, metrics);
    }

    // For unit tests: a RestClient bound to MockRestServiceServer instead of the real network.
    TurnstileVerifier(TurnstileProperties properties, Environment environment, RestClient restClient,
                      ObjectMapper objectMapper, ConduitMetrics metrics) {
        refuseTestSecretInProd(properties.secretKey(), environment);
        this.properties = properties;
        this.restClient = restClient;
        this.objectMapper = objectMapper;
        this.metrics = metrics;
    }

    // Same settings as the delivery client in WebhookService: 3 s to connect, 5 s to read, no redirects.
    private static RestClient buildRestClient() {
        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
        factory.setReadTimeout(Duration.ofSeconds(5));
        return RestClient.builder().requestFactory(factory).build();
    }

    // A test key in production would let every bot through (1x) or block every real user (2x, 3x).
    private static void refuseTestSecretInProd(String secretKey, Environment environment) {
        if (environment.matchesProfiles("prod") && TEST_SECRET_PREFIXES.stream().anyMatch(secretKey::startsWith)) {
            throw new IllegalStateException("Cloudflare Turnstile test secret key is not allowed with the prod profile");
        }
    }

    public void verify(String token, String remoteIp) {
        SiteverifyResponse response = callSiteverify(token, remoteIp);

        if (response.success()) {
            log.info("Turnstile verification result=pass");
            metrics.captchaPassed();
            return;
        }

        List<String> codes = response.errorCodes() == null ? List.of() : response.errorCodes();
        List<String> loggable = codes.stream()
                .filter(code -> code != null && LOGGABLE_CODE.matcher(code).matches())
                .limit(MAX_LOGGED_CODES)
                .toList();
        if (codes.stream().anyMatch(SERVER_SIDE_ERRORS::contains)) {
            log.warn("Turnstile verification result=error reason=cloudflare codes={}", loggable);
            metrics.captchaError();
            throw new CaptchaUnavailableException();
        }
        log.warn("Turnstile verification result=fail codes={}", loggable);
        metrics.captchaFailed();
        throw new CaptchaFailedException();
    }

    private SiteverifyResponse callSiteverify(String token, String remoteIp) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("secret", properties.secretKey());
        form.add("response", token);
        if (remoteIp != null && !remoteIp.isBlank()) {
            form.add("remoteip", remoteIp);
        }

        String body;
        try {
            body = restClient.post()
                    .uri(properties.verifyUrl())
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .body(form)
                    .retrieve() // throws for any non-2xx answer
                    .body(String.class);
        } catch (RestClientException e) {
            // Fixed category only (TIMEOUT, CONNECTION_FAILED, TARGET_HTTP_ERROR status=NNN, ...):
            // the exception's own message would contain the URL.
            throw unavailable(DeliveryErrorClassifier.forException(e));
        }

        SiteverifyResponse response;
        try {
            response = body == null ? null : objectMapper.readValue(body, SiteverifyResponse.class);
        } catch (JacksonException e) {
            throw unavailable("unparseable");
        }
        // A missing "success" must not be read as false (that would blame the user for our parsing).
        if (response == null || response.success() == null) {
            throw unavailable("unparseable");
        }
        return response;
    }

    private CaptchaUnavailableException unavailable(String reason) {
        log.warn("Turnstile verification result=error reason={}", reason);
        metrics.captchaError();
        return new CaptchaUnavailableException();
    }

    // Only the two fields we use; Cloudflare also sends challenge_ts, hostname, action and cdata.
    @JsonIgnoreProperties(ignoreUnknown = true)
    record SiteverifyResponse(
            Boolean success,
            @JsonProperty("error-codes") List<String> errorCodes
    ) {
    }
}
