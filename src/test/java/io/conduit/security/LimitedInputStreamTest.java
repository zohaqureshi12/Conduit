package io.conduit.security;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class LimitedInputStreamTest {

    @Test
    void throwsWhenBodyIsOverLimit() {
        byte[] body = new byte[150];                       // 150 bytes of data
        LimitedInputStream stream =
                new LimitedInputStream(new ByteArrayInputStream(body), 100);

        assertThrows(BodyTooLargeException.class, () -> stream.readAllBytes());
    }

    @Test
    void allowsBodyExactlyAtLimit() throws Exception {
        byte[] body = new byte[100];
        LimitedInputStream stream =
                new LimitedInputStream(new ByteArrayInputStream(body), 100);

        assertEquals(100, stream.readAllBytes().length);
    }

    @Test
    void throwsWhenBodyIsOneByteOverLimit() {
        byte[] body = new byte[101];
        LimitedInputStream stream =
                new LimitedInputStream(new ByteArrayInputStream(body), 100);

        assertThrows(BodyTooLargeException.class, () -> stream.readAllBytes());
    }
}