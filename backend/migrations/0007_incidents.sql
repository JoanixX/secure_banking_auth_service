-- Suspension is independent of administrative deactivation. A status edit
-- must neither clear an incident nor resurrect credentials after recovery.
ALTER TABLE users ADD COLUMN incident_blocked BOOLEAN NOT NULL DEFAULT FALSE,
                  ADD COLUMN security_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE refresh_tokens ADD COLUMN security_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE team_members ADD COLUMN joined_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp();

CREATE TABLE incidents (
    id UUID PRIMARY KEY,
    team_id UUID NOT NULL REFERENCES teams,
    subject_id UUID NOT NULL REFERENCES users,
    manager_id UUID NOT NULL REFERENCES users,
    reporter_id UUID NOT NULL REFERENCES users,
    evidence_id UUID NOT NULL,
    opened_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    deadline TIMESTAMPTZ NOT NULL DEFAULT (clock_timestamp() + interval '10 minutes'),
    vote_until TIMESTAMPTZ,
    status TEXT NOT NULL DEFAULT 'pending' CHECK
        (status IN ('pending','voting','suspended','dismissed','expired','recovered')),
    suspended_at TIMESTAMPTZ,
    recovery_hash TEXT UNIQUE,
    recovery_until TIMESTAMPTZ,
    CHECK (subject_id <> manager_id AND subject_id <> reporter_id)
);
CREATE UNIQUE INDEX one_live_incident ON incidents(subject_id)
    WHERE status IN ('pending','voting','suspended');
CREATE INDEX escalation_due ON incidents(deadline) WHERE status = 'pending';
CREATE INDEX voting_due ON incidents(vote_until) WHERE status = 'voting';

CREATE TABLE incident_electorate (
    incident_id UUID REFERENCES incidents,
    user_id UUID REFERENCES users,
    joined_at TIMESTAMPTZ NOT NULL,
    voted_at TIMESTAMPTZ,
    PRIMARY KEY (incident_id, user_id)
);

CREATE TABLE security_audit (
    sequence BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    incident_id UUID REFERENCES incidents,
    actor_id UUID,
    subject_id UUID NOT NULL,
    action TEXT NOT NULL,
    evidence_id UUID,
    votes INTEGER,
    eligible INTEGER
);
CREATE INDEX incident_history ON security_audit(incident_id, sequence);
CREATE FUNCTION protect_audit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'security audit is append-only';
END;
$$;
CREATE TRIGGER immutable_audit BEFORE UPDATE OR DELETE OR TRUNCATE ON security_audit
    FOR EACH STATEMENT EXECUTE FUNCTION protect_audit();

CREATE TABLE incident_outbox (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents,
    kind TEXT NOT NULL,
    recipient TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    sent_at TIMESTAMPTZ,
    UNIQUE (incident_id, kind, recipient)
);
CREATE INDEX pending_notifications ON incident_outbox(next_attempt) WHERE sent_at IS NULL;

-- Keep one durable event per revoked family, including refresh reuse.
CREATE FUNCTION audit_revocation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO security_audit(subject_id, action, evidence_id)
    SELECT DISTINCT n.user_id, 'revoked.' || n.revoked_reason, n.family_id
      FROM changed n JOIN previous p ON n.id = p.id
      WHERE p.revoked_at IS NULL AND n.revoked_at IS NOT NULL;
    RETURN NULL;
END;
$$;
CREATE TRIGGER family_audit AFTER UPDATE ON refresh_tokens
    REFERENCING OLD TABLE AS previous NEW TABLE AS changed
    FOR EACH STATEMENT EXECUTE FUNCTION audit_revocation();
