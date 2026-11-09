package io.conduit.security;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class OutputSanitizerTest {

    private final OutputSanitizer sanitizer = new OutputSanitizer();

    @Test
    void everyoneMentionIsNeutralized() {
        String result = sanitizer.sanitize("Hello @everyone, look!");

        assertFalse(result.toLowerCase().contains("@everyone"));
    }

    @Test
    void hereAndDifferentLetterCasesAreNeutralized() {
        String[] inputs = {"@here", "@HERE", "@Everyone", "@EVERYONE", "ping @HeRe now"};

        for (String input : inputs) {
            String result = sanitizer.sanitize(input).toLowerCase();

            assertFalse(result.contains("@everyone"), "Still a mention: " + input);
            assertFalse(result.contains("@here"), "Still a mention: " + input);
        }
    }
    @Test
    void joinTrickDoesNotCreateAMention() {
        String result = sanitizer.sanitize("@ever@everyoneyone");

        assertFalse(result.toLowerCase().contains("@everyone"));
        assertFalse(result.toLowerCase().contains("@here"));
    }

    @Test
    void normalTextAndEmailsAreUnchanged() {
        String[] inputs = {
                "Pull request merged by Zoha",
                "Contact bob@example.com for help",
                "Build #42 passed in 3.5s"
        };

        for (String input : inputs) {
            assertEquals(input, sanitizer.sanitize(input));
        }
    }
    @Test
    void nullInputReturnsEmptyTextInsteadOfCrashing() {
        assertEquals("", sanitizer.sanitize(null));
    }
    @Test
    void slackBroadcastMentionsAreNeutralized() {
        String[] inputs = {"<!channel>", "<!here>", "<!everyone>", "<!channel|x>", "<!CHANNEL>", "hi <!here> team"};

        for (String input : inputs) {
            String result = sanitizer.sanitize(input).toLowerCase();

            assertFalse(result.contains("<!channel"), "Still a mention: " + input);
            assertFalse(result.contains("<!here"), "Still a mention: " + input);
            assertFalse(result.contains("<!everyone"), "Still a mention: " + input);
        }
    }
}