-- NULL = not verified. Existing users stay NULL.
ALTER TABLE users
    ADD COLUMN email_verified_at TIMESTAMPTZ NULL;

-- One-time tokens sent by email. Only the SHA-256 hash is stored, never the token itself.
CREATE TABLE user_tokens (
    id         BIGSERIAL PRIMARY KEY,
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose    TEXT NOT NULL CHECK (purpose IN ('VERIFY_EMAIL', 'RESET_PASSWORD')),
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Postgres does not index foreign keys on its own (unlike MySQL's InnoDB).
CREATE INDEX idx_user_tokens_user_id ON user_tokens(user_id);
