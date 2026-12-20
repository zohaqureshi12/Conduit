package io.conduit.mail;

import jakarta.mail.internet.AddressException;
import jakarta.mail.internet.InternetAddress;
import org.springframework.boot.context.properties.ConfigurationProperties;

// Conduit's own mail settings (conduit.mail.*). The SMTP server itself is configured under spring.mail.*.
@ConfigurationProperties(prefix = "conduit.mail")
public record EmailProperties(String from) {

    public EmailProperties {
        if (from == null || from.isBlank()) {
            throw new IllegalStateException("conduit.mail.from must be set (MAIL_FROM)");
        }
        try {
            // strict = true: a single, well-formed address, so a typo stops startup instead of every send.
            new InternetAddress(from, true);
        } catch (AddressException e) {
            throw new IllegalStateException("conduit.mail.from is not a valid email address");
        }
    }
}
