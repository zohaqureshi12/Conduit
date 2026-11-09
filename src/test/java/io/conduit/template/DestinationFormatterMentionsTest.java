package io.conduit.template;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DestinationFormatterMentionsTest {

    private final ObjectMapper mapper = JsonMapper.builder().build();
    private final DestinationFormatter formatter = new DestinationFormatter(mapper);

    @Test
    void discordBodyTellsDiscordToPingNobody() {
        JsonNode root = mapper.readTree(formatter.format("DISCORD", "hi"));

        assertEquals("hi", root.get("content").asString());
        assertTrue(root.has("allowed_mentions"), "allowed_mentions is missing");

        JsonNode parse = root.get("allowed_mentions").get("parse");
        assertTrue(parse.isArray(), "parse must be a list");
        assertEquals(0, parse.size(), "parse must be an empty list");
    }

    @Test
    void slackBodyHasNoAllowedMentions() {
        JsonNode root = mapper.readTree(formatter.format("SLACK", "hi"));

        assertFalse(root.has("allowed_mentions"));
    }
}