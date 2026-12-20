package io.conduit.exception;

// An email could not be sent. No message and no cause on purpose: Spring's MailException texts can
// contain email addresses, and future email bodies contain secret links. The sender has already
// logged a short reason category.
public class EmailSendException extends RuntimeException {

    public EmailSendException() {
        super(null, null, false, false);
    }
}
