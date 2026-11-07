package io.conduit.template;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import static org.junit.jupiter.api.Assertions.assertEquals;

class TemplateEngineTest {

    private final TemplateEngine engine = new TemplateEngine(JsonMapper.builder().build());

    @Test
    void replacesSimplePlaceholder() {
        assertEquals("Hello Zoa", engine.render("Hello {{name}}", "{\"name\":\"Zoa\"}"));
    }

    @Test
    void replacesNestedPath() {
        String payload = "{\"sender\":{\"login\":\"zoa\"}}";
        assertEquals("By zoa", engine.render("By {{sender.login}}", payload));
    }

    @Test
    void missingPathShowsMarker() {
        assertEquals("[missing: pull_request.title]",
                engine.render("{{pull_request.title}}", "{\"action\":\"starred\"}"));
    }

    @Test
    void templateWithoutPlaceholdersIsUnchanged() {
        assertEquals("plain text", engine.render("plain text", "{\"a\":1}"));
    }

    @Test
    void numbersAndBooleansPrintAsText() {
        assertEquals("5 true", engine.render("{{count}} {{ok}}", "{\"count\":5,\"ok\":true}"));
    }

    @Test
    void replacesMultiplePlaceholders() {
        assertEquals("A=1, B=2", engine.render("A={{a}}, B={{b}}", "{\"a\":1,\"b\":2}"));
    }

    @Test
    void spacesInsideBracesAreAllowed() {
        assertEquals("Zoa", engine.render("{{ name }}", "{\"name\":\"Zoa\"}"));
    }

    @Test
    void jsonNullShowsMissingMarker() {
        assertEquals("[missing: x]", engine.render("{{x}}", "{\"x\":null}"));
    }

    @Test
    void objectValueShowsMarkerInsteadOfDump() {
        assertEquals("[not a simple value: sender]",
                engine.render("{{sender}}", "{\"sender\":{\"login\":\"zoa\"}}"));
    }

    @Test
    void dollarSignsInValuesAreSafe() {
        assertEquals("Cost $5", engine.render("Cost {{price}}", "{\"price\":\"$5\"}"));
    }

    @Test
    void invalidPayloadMakesEverythingMissing() {
        assertEquals("[missing: a]", engine.render("{{a}}", "not json"));
    }
}