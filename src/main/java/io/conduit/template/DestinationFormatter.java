package io.conduit.template;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.util.Map;

@Component
@RequiredArgsConstructor
public class DestinationFormatter {

    static final int DISCORD_MAX_LENGTH = 2000;

    private final ObjectMapper objectMapper;

    public String format(String targetType, String text) {
        String safeText = text == null ? "" : text;
        return switch (targetType) {
            case "DISCORD" -> toJson("content", truncate(safeText, DISCORD_MAX_LENGTH));
            case "SLACK", "GENERIC" -> toJson("text", safeText);
            default -> throw new IllegalArgumentException("Unknown target type: " + targetType);
        };
    }

    private String toJson(String field, String value) {
        return objectMapper.writeValueAsString(Map.of(field, value));
    }

    private String truncate(String text, int max) {
        if (text.length() <= max) {
            return text;
        }
        return text.substring(0, max - 3) + "...";
    }
}