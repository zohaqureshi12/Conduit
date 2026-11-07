package io.conduit.template;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
@RequiredArgsConstructor
public class TemplateEngine {

    // Matches {{ some.path }} (spaces inside the braces are allowed)
    private static final Pattern PLACEHOLDER =
            Pattern.compile("\\{\\{\\s*([A-Za-z0-9_.\\-]+)\\s*}}");

    private final ObjectMapper objectMapper;

    public String render(String template, String payloadJson) {
        if (template == null) {
            return "";
        }
        Object root = parse(payloadJson);

        Matcher matcher = PLACEHOLDER.matcher(template);
        StringBuilder result = new StringBuilder();
        while (matcher.find()) {
            String path = matcher.group(1);
            matcher.appendReplacement(result, Matcher.quoteReplacement(resolve(root, path)));
        }
        matcher.appendTail(result);
        return result.toString();
    }

    private Object parse(String payloadJson) {
        try {
            return objectMapper.readValue(payloadJson, Object.class);
        } catch (JacksonException | IllegalArgumentException e) {
            return null; // every placeholder will show as missing
        }
    }

    private String resolve(Object root, String path) {
        Object current = root;
        for (String key : path.split("\\.")) {
            if (current instanceof Map<?, ?> map && map.containsKey(key)) {
                current = map.get(key);
            } else {
                return "[missing: " + path + "]";
            }
        }
        if (current == null) {
            return "[missing: " + path + "]";
        }
        if (current instanceof Map || current instanceof Iterable) {
            return "[not a simple value: " + path + "]";
        }
        return String.valueOf(current);
    }
}