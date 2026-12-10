package io.conduit.template;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Map;

@Component
@RequiredArgsConstructor
public class DestinationFormatter {

    static final int DISCORD_MAX_LENGTH = 2000;

    private final ObjectMapper objectMapper;

    public String format(String targetType, String text) {
        String safeText = text == null ? "" : text;
        return switch (targetType) {
            case "DISCORD" -> toDiscordJson(truncate(safeText, DISCORD_MAX_LENGTH)); // CHANGED
            case "SLACK", "GENERIC" -> toJson("text", safeText);
            default -> throw new IllegalArgumentException("Unknown target type: " + targetType);
        };
    }

    private String toJson(String field, String value) {
        return objectMapper.writeValueAsString(Map.of(field, value));
    }

    // NEW: Discord body with an empty "parse" list, so Discord pings nobody
    private String toDiscordJson(String content) {
        Map<String, Object> body = Map.of(
                "content", content,
                "allowed_mentions", Map.of("parse", List.of()));
        return objectMapper.writeValueAsString(body);
    }

    private String truncate(String text, int max) {
        if (text.length() <= max) {
            return text;
        }
        int cut = max - 3;
        // Emoji and other characters outside the basic range take two Java chars (a surrogate pair).
        // Cutting between the two leaves half a character, so cut one char earlier instead.
        if (Character.isHighSurrogate(text.charAt(cut - 1))) {
            cut--;
        }
        return text.substring(0, cut) + "...";
    }
}