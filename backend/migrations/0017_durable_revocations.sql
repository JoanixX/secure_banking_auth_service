-- A legacy Redis counter cannot establish a trustworthy initial revision.
-- Existing accounts start at one. Legacy claims lack "rev" and decode as
-- zero. New accounts have never had legacy credentials.
ALTER TABLE users ADD COLUMN token_version BIGINT NOT NULL DEFAULT 1
    CHECK (token_version BETWEEN 0 AND 9007199254740991);
ALTER TABLE users ALTER COLUMN token_version SET DEFAULT 0;

-- Retire state bound to legacy claims. Standalone, unspent first-party
-- refresh credentials can still rotate against the current account.
UPDATE refresh_tokens SET revoked_at=clock_timestamp(), revoked_reason='revision_upgrade'
WHERE revoked_at IS NULL AND family_id IN (SELECT id FROM browser_sessions);
UPDATE oauth_sessions SET revoked_reason='revision_upgrade' WHERE revoked_reason IS NULL;

-- Only pending work lives here. The append-only audit survives delivery.
CREATE TABLE revocation_outbox (
    user_id UUID NOT NULL REFERENCES users ON DELETE CASCADE,
    version BIGINT NOT NULL CHECK (version BETWEEN 1 AND 9007199254740991),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    next_attempt TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    attempts BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, version)
);
CREATE INDEX revocation_due ON revocation_outbox(next_attempt);
ALTER TABLE security_audit ADD COLUMN token_version BIGINT;
