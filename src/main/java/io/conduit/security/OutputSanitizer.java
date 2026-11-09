package io.conduit.security;

import org.springframework.stereotype.Component;

import java.util.regex.Pattern;

@Component
public class OutputSanitizer {

    // Discord style: "@everyone" or "@here" in any letter case
    private static final Pattern DISCORD_BROADCAST =
            Pattern.compile("@(everyone|here)", Pattern.CASE_INSENSITIVE);

    // Slack style: "<!channel", "<!here" or "<!everyone" in any letter case
    private static final Pattern SLACK_BROADCAST =
            Pattern.compile("<!(channel|here|everyone)", Pattern.CASE_INSENSITIVE);

    public String sanitize(String text) {
        if (text == null) {
            return "";
        }
        String result = DISCORD_BROADCAST.matcher(text).replaceAll("@\u200B$1");
        result = SLACK_BROADCAST.matcher(result).replaceAll("<!\u200B$1");
        return result;
    }
}