package io.conduit.controller;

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
            @RequestBody String rawPayload) {
        return webhookService.processWebhook(endpointToken, rawPayload);
    }
}