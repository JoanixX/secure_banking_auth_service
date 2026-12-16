-- A privileged session must be traceable to a verified second factor.
-- Pre-upgrade refresh chains have no such proof.
ALTER TABLE refresh_tokens ADD COLUMN mfa_verified BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE admin_totp (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    -- AES-256-GCM nonce, 160-bit seed and authentication tag.
    sealed_seed BYTEA NOT NULL CHECK (octet_length(sealed_seed) = 48),
    provisioned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_step BIGINT CHECK (last_step >= 0)
);
