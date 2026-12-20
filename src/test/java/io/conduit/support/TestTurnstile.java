package io.conduit.support;

// Cloudflare's published dummy Turnstile token. Cloudflare's test secret keys accept only this token,
// and real secret keys reject it, so it can never pass a real check.
public final class TestTurnstile {

    public static final String DUMMY_TOKEN = "XXXX.DUMMY.TOKEN.XXXX";

    private TestTurnstile() {
    }
}
