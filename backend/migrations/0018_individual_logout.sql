-- First-party JWT IDs are random UUIDs. The authorization check needs
-- neither a bearer nor a link from the temporary deny list to an account.
CREATE TABLE revoked_access_tokens (
    jti UUID PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX revoked_access_expiry ON revoked_access_tokens (expires_at);
