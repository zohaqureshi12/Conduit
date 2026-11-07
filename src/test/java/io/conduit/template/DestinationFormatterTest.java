package io.conduit.template;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DestinationFormatterTest {

    private final JsonMapper mapper = JsonMapper.builder().build();
    private final DestinationFormatter formatter = new DestinationFormatter(mapper);

    @Test
    void discordUsesContentField() {
        assertEquals("{\"content\":\"hello\"}", formatter.format("DISCORD", "hello"));
    }

    @Test
    void slackUsesTextField() {
        assertEquals("{\"text\":\"hello\"}", formatter.format("SLACK", "hello"));
    }

    @Test
    void genericUsesTextField() {
        assertEquals("{\"text\":\"hello\"}", formatter.format("GENERIC", "hello"));
    }

    @Test
    void quotesAndNewlinesStayValidJson() {
        String text = "He said \"hi\"\nsecond line";
        JsonNode parsed = mapper.readTree(formatter.format("DISCORD", text));
        assertEquals(text, parsed.get("content").asString());
    }

    @Test
    void discordMessageIsCutAt2000Characters() {
        String longText = "a".repeat(3000);
        JsonNode parsed = mapper.readTree(formatter.format("DISCORD", longText));
        String content = parsed.get("content").asString();
        assertEquals(2000, content.length());
        assertTrue(content.endsWith("..."));
    }

    @Test
    void nullTextBecomesEmptyString() {
        assertEquals("{\"content\":\"\"}", formatter.format("DISCORD", null));
    }

    @Test
    void unknownTargetTypeIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> formatter.format("TELEGRAM", "x"));
    }
}