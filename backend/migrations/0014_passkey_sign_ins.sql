-- Keep a durable receipt even after the browser session is deleted. An
-- accepted challenge cannot mint another session after a Redis restore.
CREATE TABLE passkey_sign_ins (
    transaction_id UUID PRIMARY KEY,
    passkey_id UUID NOT NULL REFERENCES passkeys(id) ON DELETE CASCADE,
    family_id UUID NOT NULL UNIQUE,
    signed_in_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX passkey_sign_ins_by_key ON passkey_sign_ins(passkey_id);

-- Retiring one key closes exactly the families opened with that key.
-- Existing family triggers erase the sealed sessions and record withdrawal.
CREATE FUNCTION revoke_passkey_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE refresh_tokens r
       SET revoked_at=clock_timestamp(), revoked_reason='passkey_revoked'
      FROM passkey_sign_ins s
     WHERE s.passkey_id=NEW.id AND r.family_id=s.family_id
       AND r.user_id=NEW.user_id AND r.revoked_at IS NULL;
    RETURN NEW;
END;
$$;

CREATE TRIGGER passkey_session_revocation AFTER UPDATE OF revoked_at ON passkeys
    FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
    EXECUTE FUNCTION revoke_passkey_sessions();
