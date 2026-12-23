-- A server UUID identifies the management resource. Credential IDs stay
-- unique across accounts, including after withdrawal.
CREATE TABLE passkeys (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users ON DELETE CASCADE,
    rp_id TEXT NOT NULL,
    credential_id BYTEA UNIQUE NOT NULL CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    credential JSONB NOT NULL,
    label TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    revoked_at TIMESTAMPTZ,
    revoked_by UUID CHECK (revoked_by = user_id)
);
CREATE INDEX active_passkeys ON passkeys(user_id, rp_id) WHERE revoked_at IS NULL;

-- Include changes from incident handling in the same append-only audit.
CREATE FUNCTION audit_passkey() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO security_audit(subject_id, actor_id, action, evidence_id)
        VALUES (NEW.user_id, NEW.user_id, 'passkey.registered', NEW.id);
    ELSIF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
        INSERT INTO security_audit(subject_id, actor_id, action, evidence_id)
        VALUES (NEW.user_id, NEW.revoked_by,
                'passkey.revoked', NEW.id);
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER passkey_audit AFTER INSERT OR UPDATE OF revoked_at ON passkeys
    FOR EACH ROW EXECUTE FUNCTION audit_passkey();

-- A recovery must never restore an earlier authenticator.
CREATE FUNCTION retire_passkeys() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE passkeys SET revoked_at=clock_timestamp()
    WHERE user_id=NEW.id AND revoked_at IS NULL;
    RETURN NEW;
END;
$$;
CREATE TRIGGER retire_passkeys_on_epoch AFTER UPDATE OF security_epoch ON users
    FOR EACH ROW WHEN (OLD.security_epoch IS DISTINCT FROM NEW.security_epoch)
    EXECUTE FUNCTION retire_passkeys();
