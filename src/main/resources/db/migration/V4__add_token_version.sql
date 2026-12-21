-- Copied into every JWT as the claim "tv". Adding 1 invalidates all of the user's existing JWTs.
ALTER TABLE users
    ADD COLUMN token_version INT NOT NULL DEFAULT 0;
