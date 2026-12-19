-- Keep long-lived delegated credentials separate from first-party sessions.
-- The family row is the serialization point for rotation and revocation.
CREATE TABLE oauth_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sid TEXT NOT NULL UNIQUE,
    issuer TEXT NOT NULL,
    client_id UUID NOT NULL REFERENCES oauth_clients,
    user_id UUID NOT NULL REFERENCES users,
    grant_data JSONB NOT NULL,
    idle_until TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_reason TEXT,
    CHECK (idle_until <= expires_at),
    CHECK (grant_data->>'sub' = user_id::text)
);
CREATE INDEX oauth_sessions_subject ON oauth_sessions(user_id) WHERE revoked_reason IS NULL;
CREATE INDEX oauth_sessions_client ON oauth_sessions(client_id) WHERE revoked_reason IS NULL;
CREATE INDEX oauth_sessions_expiry ON oauth_sessions(expires_at);

-- Keep spent digests until the whole family expires to detect older replays.
CREATE TABLE oauth_refresh_tokens (
    token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 43),
    session_id UUID NOT NULL REFERENCES oauth_sessions ON DELETE CASCADE,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    used_at TIMESTAMPTZ
);
CREATE INDEX oauth_refresh_history ON oauth_refresh_tokens(session_id);
CREATE UNIQUE INDEX one_oauth_successor ON oauth_refresh_tokens(session_id) WHERE used_at IS NULL;

CREATE FUNCTION audit_oauth_revocation() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    case_id UUID;
BEGIN
    INSERT INTO security_audit(subject_id, action, evidence_id)
    VALUES (NEW.user_id, 'oauth.revoked.' || NEW.revoked_reason, NEW.id);
    -- Only a current manager for this exact registered team can receive a case.
    IF NEW.revoked_reason = 'reuse_detected' THEN
        INSERT INTO incidents(id, team_id, subject_id, manager_id, evidence_id)
        SELECT gen_random_uuid(), a.team_id, a.subject_id, a.manager_id, NEW.id
        FROM oauth_clients c JOIN teams t ON t.id=c.team_id AND t.application_id=c.application_id
        JOIN team_assignments a ON a.team_id=t.id AND a.subject_id=NEW.user_id
        JOIN users u ON u.id=a.subject_id
        WHERE c.id=NEW.client_id AND u.is_active AND NOT u.incident_blocked
        ON CONFLICT DO NOTHING RETURNING id INTO case_id;
        IF case_id IS NOT NULL THEN
            INSERT INTO security_audit(incident_id, subject_id, action, evidence_id)
            VALUES (case_id, NEW.user_id, 'refresh_replay', NEW.id);
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER oauth_revoked AFTER UPDATE OF revoked_reason ON oauth_sessions
    FOR EACH ROW WHEN (OLD.revoked_reason IS NULL AND NEW.revoked_reason IS NOT NULL)
    EXECUTE FUNCTION audit_oauth_revocation();

CREATE FUNCTION retire_oauth_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'oauth_clients' THEN
        UPDATE oauth_sessions SET revoked_reason='client_disabled'
        WHERE client_id=NEW.id AND revoked_reason IS NULL;
    ELSE
        UPDATE oauth_sessions SET revoked_reason='identity_changed'
        WHERE user_id=NEW.id AND revoked_reason IS NULL;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER retire_client_sessions AFTER UPDATE OF disabled_at ON oauth_clients
    FOR EACH ROW WHEN (NEW.disabled_at IS NOT NULL) EXECUTE FUNCTION retire_oauth_sessions();
CREATE TRIGGER retire_identity_sessions AFTER UPDATE OF role, is_active, security_epoch, incident_blocked ON users
    FOR EACH ROW WHEN (OLD.role <> NEW.role OR NOT NEW.is_active
        OR OLD.security_epoch <> NEW.security_epoch OR NEW.incident_blocked)
    EXECUTE FUNCTION retire_oauth_sessions();

-- A later re-grant must not resurrect offline payment access.
CREATE FUNCTION retire_payment_grants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE oauth_sessions s SET revoked_reason='permission_withdrawn'
    FROM oauth_clients c
    WHERE s.client_id=c.id AND c.team_id=OLD.team_id AND s.user_id=OLD.subject_id
      AND s.revoked_reason IS NULL AND (
        ('payments:approve' = ANY(string_to_array(s.grant_data->>'scope',' '))
           AND (TG_OP='DELETE' OR NEW.access_role <> 'approver')) OR
        ('payments:read' = ANY(string_to_array(s.grant_data->>'scope',' '))
           AND (TG_OP='DELETE' OR NEW.access_role = 'none')));
    RETURN NULL;
END;
$$;
CREATE TRIGGER retire_payment_sessions AFTER DELETE OR UPDATE OF access_role ON team_assignments
    FOR EACH ROW EXECUTE FUNCTION retire_payment_grants();
