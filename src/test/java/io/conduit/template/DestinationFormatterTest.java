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
        // CHANGED: read the JSON and check the "content" field by name
        JsonNode parsed = mapper.readTree(formatter.format("DISCORD", "hello"));
        assertEquals("hello", parsed.get("content").asString());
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
    void discordCutNeverSplitsAnEmoji() {
        String emoji = "😀"; // one emoji = two Java chars (high + low surrogate)

        // Emoji at indexes 1996-1997: the normal cut (1997) would land between its two halves.
        String straddling = "a".repeat(1996) + emoji + "b".repeat(100);
        String cut = mapper.readTree(formatter.format("DISCORD", straddling)).get("content").asString();
        assertEquals("a".repeat(1996) + "...", cut); // emoji dropped whole, 1999 chars

        // Emoji at indexes 1995-1996: fits entirely before the cut, so it is kept.
        String fitting = "a".repeat(1995) + emoji + "b".repeat(100);
        String kept = mapper.readTree(formatter.format("DISCORD", fitting)).get("content").asString();
        assertEquals("a".repeat(1995) + emoji + "...", kept);
        assertEquals(2000, kept.length());
    }

    @Test
    void nullTextBecomesEmptyString() {
        // CHANGED: read the JSON and check that "content" is an empty text
        JsonNode parsed = mapper.readTree(formatter.format("DISCORD", null));
        assertEquals("", parsed.get("content").asString());
    }

    @Test
    void unknownTargetTypeIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> formatter.format("TELEGRAM", "x"));
    }
}