package io.conduit.logging;

import org.apache.logging.log4j.core.config.Configurator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.net.URISyntaxException;
import java.net.URL;

import static org.assertj.core.api.Assertions.assertThat;

// Log injection protection: a CR/LF inside a message or an exception message must not start
// a new log line. Plain JUnit (no Spring context); reads what the console appender prints.
@ExtendWith(OutputCaptureExtension.class)
class LogEncodingTest {

    private static final Logger log = LoggerFactory.getLogger(LogEncodingTest.class);

    // Without a Spring context nothing loads log4j2-spring.xml (only Spring Boot does), so Log4j2
    // would use its built-in default config, or whatever an earlier test left behind. Loading the
    // real file here makes this test check OUR pattern and not depend on test order.
    @BeforeAll
    static void loadRealLoggingConfig() throws URISyntaxException {
        URL config = LogEncodingTest.class.getResource("/log4j2-spring.xml");
        assertThat(config).as("log4j2-spring.xml on the classpath").isNotNull();
        Configurator.reconfigure(config.toURI());
    }

    @Test
    void newlineInMessageIsWrittenAsText(CapturedOutput output) {
        log.info("first\nFAKE ERROR line");

        assertThat(output.getOut()).contains("first\\nFAKE ERROR line");
        assertThat(output.getOut().lines()).noneMatch(line -> line.startsWith("FAKE"));
    }

    @Test
    void exceptionMessageAndStackTraceStayOnOneLine(CapturedOutput output) {
        log.error("boom", new RuntimeException("evil\r\nINJECTED"));

        assertThat(output.getOut().lines()).noneMatch(line -> line.startsWith("INJECTED"));
        // The whole event is one line: message, exception, its message and the stack frames.
        assertThat(output.getOut().lines())
                .filteredOn(line -> line.contains("boom"))
                .singleElement()
                .satisfies(line -> assertThat(line)
                        .contains("java.lang.RuntimeException: evil\\r\\nINJECTED")
                        .contains("at io.conduit.logging.LogEncodingTest"));
    }
}
