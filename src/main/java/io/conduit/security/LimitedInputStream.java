package io.conduit.security;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;

public class LimitedInputStream extends FilterInputStream {

    private final long maxBytes;
    private long bytesRead = 0;

    public LimitedInputStream(InputStream in, long maxBytes) {
        super(in);
        this.maxBytes = maxBytes;
    }

    // Must override both read methods, otherwise one of them bypasses the counter.
    @Override
    public int read() throws IOException {
        int b = super.read();
        if (b != -1) {
            count(1);
        }
        return b;
    }

    @Override
    public int read(byte[] buf, int off, int len) throws IOException {
        int n = super.read(buf, off, len);
        if (n > 0) {
            count(n);
        }
        return n;
    }

    // ">" not ">=": exactly maxBytes is allowed.
    private void count(int n) throws IOException {
        bytesRead += n;
        if (bytesRead > maxBytes) {
            throw new BodyTooLargeException("Body exceeds " + maxBytes + " bytes");
        }
    }
}