-- Automated reports are attributed to the service instead of a human.
ALTER TABLE incidents ALTER COLUMN reporter_id DROP NOT NULL;

-- Queue messages in the transaction that owns the corresponding event.
-- Use synthetic addresses even if a real address is attached to an account.
CREATE FUNCTION queue_incident_mail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.action IN ('reported','refresh_replay') THEN
        INSERT INTO incident_outbox(incident_id, kind, recipient)
        SELECT id, 'manager_review', manager_id::text FROM incidents WHERE id=NEW.incident_id;
    ELSIF NEW.action = 'voting' THEN
        INSERT INTO incident_outbox(incident_id, kind, recipient)
        SELECT incident_id, 'vote_requested', user_id::text FROM incident_electorate
          WHERE incident_id=NEW.incident_id;
    ELSIF NEW.action IN ('suspended','recovered') THEN
        INSERT INTO incident_outbox(incident_id, kind, recipient)
        VALUES (NEW.incident_id, NEW.action, NEW.subject_id::text);
    END IF;
    IF NEW.action IN ('reported','refresh_replay','suspended','recovered','expired','voting') THEN
        INSERT INTO incident_outbox(incident_id, kind, recipient)
        VALUES (NEW.incident_id, NEW.action, 'security');
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER queue_notices AFTER INSERT ON security_audit
    FOR EACH ROW WHEN (NEW.incident_id IS NOT NULL) EXECUTE FUNCTION queue_incident_mail();

-- A spent token may indicate a lost response. Request review only where the
-- subject has exactly one current assignment. Never infer an affected team.
CREATE FUNCTION request_replay_review() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    case_id UUID;
BEGIN
    INSERT INTO incidents(id, team_id, subject_id, manager_id, evidence_id)
    SELECT gen_random_uuid(), team_id, subject_id, manager_id, NEW.evidence_id
    FROM team_assignments a JOIN users u ON a.subject_id=u.id
    WHERE u.id=NEW.subject_id AND u.role='user' AND u.is_active AND NOT u.incident_blocked
      AND (SELECT count(*) FROM team_assignments WHERE subject_id=u.id)=1
    ON CONFLICT DO NOTHING RETURNING id INTO case_id;
    IF case_id IS NOT NULL THEN
        INSERT INTO security_audit(incident_id, subject_id, action, evidence_id)
        VALUES (case_id,NEW.subject_id,'refresh_replay',NEW.evidence_id);
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER replay_review AFTER INSERT ON security_audit
    FOR EACH ROW WHEN (NEW.action='revoked.reuse_detected') EXECUTE FUNCTION request_replay_review();
