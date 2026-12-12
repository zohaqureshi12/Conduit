package io.conduit.controller;

import io.conduit.logging.RequestIdFilter;
import io.conduit.security.HmacVerifier;
import io.conduit.service.WebhookService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/hooks")
@RequiredArgsConstructor
public class WebhookController {

    private final WebhookService webhookService;

    @PostMapping("/{endpointToken}")
    public ResponseEntity<String> receiveWebhook(
            @PathVariable String endpointToken,
            // byte[] keeps the exact bytes the sender signed; the service decodes them after the HMAC check.
            @RequestBody byte[] rawBody,
            // Optional here so a missing header reaches our own 401, not Spring's 400.
            @RequestHeader(value = HmacVerifier.HEADER_NAME, required = false) String signatureHeader,
            // Set by RequestIdFilter (server-side, never from the client). Becomes the executionUuid.
            @RequestAttribute(name = RequestIdFilter.ATTRIBUTE, required = false) String requestId) {
        return webhookService.processWebhook(endpointToken, rawBody, signatureHeader, requestId);
    }
}