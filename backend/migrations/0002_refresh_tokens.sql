-- Refresh tokens are opaque random strings. Only their SHA-256 digest is
-- stored, so a database dump does not hand an attacker usable session
-- credentials.
--
-- Every token belongs to a family. A family is created at login and extended
-- by rotation: each refresh consumes one row and issues its successor in the
-- same family. Presenting an already-consumed row means two parties hold
-- tokens from one family, which is the signature of theft, so the whole family
-- is revoked at once.
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id             UUID PRIMARY KEY,
    user_id        UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    family_id      UUID        NOT NULL,
    token_hash     TEXT        NOT NULL UNIQUE,
    issued_at      TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    used_at        TIMESTAMPTZ,
    revoked_at     TIMESTAMPTZ,
    revoked_reason TEXT,
    replaced_by    UUID
);

CREATE INDEX IF NOT EXISTS refresh_tokens_user_idx ON refresh_tokens (user_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_family_idx ON refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_expires_idx ON refresh_tokens (expires_at);
