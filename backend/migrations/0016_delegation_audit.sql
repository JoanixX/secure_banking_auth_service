-- Historical identifiers survive team deletion. No invitation address, token,
-- credential or request body is copied to the append-only ledger.
ALTER TABLE security_audit ADD COLUMN team_id UUID;

CREATE FUNCTION audit_invitation_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.id <> OLD.id THEN
        IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NULL THEN
            INSERT INTO security_audit(actor_id, subject_id, action, evidence_id)
            VALUES (NEW.issued_by, OLD.issued_by, 'invitation.replaced', OLD.id);
        END IF;
        INSERT INTO security_audit(actor_id, subject_id, action, evidence_id)
        VALUES (NEW.issued_by, NEW.issued_by, 'invitation.issued', NEW.id);
    ELSIF NEW.revoked_at IS NOT NULL AND OLD.revoked_at IS NULL THEN
        INSERT INTO security_audit(actor_id, subject_id, action, evidence_id)
        VALUES (NEW.revoked_by, NEW.issued_by, 'invitation.revoked', NEW.id);
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER invitation_audit AFTER INSERT OR UPDATE ON invitations
    FOR EACH ROW EXECUTE FUNCTION audit_invitation_change();

-- A transaction-local actor also covers cascading withdrawals. Database
-- maintenance and automatic cleanup without an operator have a null actor.
CREATE FUNCTION audit_team_change() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    operator_id UUID := NULLIF(current_setting('bank.team_actor', true), '')::uuid;
BEGIN
    IF TG_TABLE_NAME = 'team_members' THEN
        IF TG_OP = 'DELETE' THEN
            INSERT INTO security_audit(actor_id, subject_id, team_id, action)
            VALUES (operator_id, OLD.user_id, OLD.team_id, 'membership.removed');
        ELSE
            INSERT INTO security_audit(actor_id, subject_id, team_id, action)
            VALUES (operator_id, NEW.user_id, NEW.team_id,
                    CASE WHEN NEW.is_manager THEN 'membership.manager' ELSE 'membership.member' END);
        END IF;
    ELSIF TG_OP = 'DELETE' THEN
        INSERT INTO security_audit(actor_id, subject_id, team_id, action, evidence_id)
        VALUES (operator_id, OLD.subject_id, OLD.team_id, 'assignment.removed', OLD.manager_id);
    ELSIF TG_OP = 'INSERT' THEN
        INSERT INTO security_audit(actor_id, subject_id, team_id, action, evidence_id)
        VALUES (operator_id, NEW.subject_id, NEW.team_id, 'assignment.added', NEW.manager_id);
    ELSIF OLD.access_role IS DISTINCT FROM NEW.access_role THEN
        INSERT INTO security_audit(actor_id, subject_id, team_id, action, evidence_id)
        VALUES (operator_id, NEW.subject_id, NEW.team_id, 'access.' || NEW.access_role, NEW.manager_id);
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER membership_audit AFTER INSERT OR DELETE ON team_members
    FOR EACH ROW EXECUTE FUNCTION audit_team_change();
CREATE TRIGGER assignment_audit AFTER INSERT OR UPDATE OR DELETE ON team_assignments
    FOR EACH ROW EXECUTE FUNCTION audit_team_change();
