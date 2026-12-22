-- The public device ID is a refresh family ID, never a cookie credential.
CREATE TABLE browser_sessions (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users ON DELETE CASCADE,
    handle_hash TEXT UNIQUE NOT NULL,
    device TEXT NOT NULL,
    sealed_pair BYTEA NOT NULL,
    renew_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX browser_sessions_by_user ON browser_sessions(user_id, last_seen DESC);
CREATE INDEX browser_expiry ON browser_sessions(expires_at);

-- Drop the encrypted credentials on any family revocation, including direct
-- API logout, incident suspension, administrative withdrawal and replay.
CREATE FUNCTION erase_browser_pair() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM browser_sessions b USING changed n
    WHERE b.id=n.family_id AND n.revoked_at IS NOT NULL;
    RETURN NULL;
END;
$$;
CREATE TRIGGER erase_browser_credentials AFTER UPDATE ON refresh_tokens
    REFERENCING NEW TABLE AS changed FOR EACH STATEMENT EXECUTE FUNCTION erase_browser_pair();
