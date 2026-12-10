package io.conduit.security;

import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

import java.io.IOException;

public class LimitedRequestWrapper extends HttpServletRequestWrapper {

    private final long maxBytes;
    private ServletInputStream limitedStream;

    public LimitedRequestWrapper(HttpServletRequest request, long maxBytes) {
        super(request);
        this.maxBytes = maxBytes;
    }

    // Same stream every time: a second call must not restart the counter.
    @Override
    public ServletInputStream getInputStream() throws IOException {
        if (limitedStream == null) {
            ServletInputStream original = super.getInputStream();
            LimitedInputStream counted =
                    new LimitedInputStream(original, maxBytes);
            limitedStream = new ServletInputStream() {
                @Override
                public int read() throws IOException {
                    return counted.read();
                }

                @Override
                public int read(byte[] b, int off, int len) throws IOException {
                    return counted.read(b, off, len);
                }

                @Override
                public boolean isFinished() {
                    return original.isFinished();
                }

                @Override
                public boolean isReady() {
                    return original.isReady();
                }

                @Override
                public void setReadListener(jakarta.servlet.ReadListener listener) {
                    original.setReadListener(listener);
                }
            };
        }
        return limitedStream;
    }
}