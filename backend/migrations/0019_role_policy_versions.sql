-- An empty role still has a version. Independent databases and recreated
-- policies must not collide in a shared or restored Redis instance.
CREATE TABLE role_policy_versions (
    role TEXT PRIMARY KEY,
    version UUID NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO role_policy_versions (role)
SELECT role FROM role_permissions
UNION SELECT unnest(ARRAY['super_admin','admin','moderator','user']);

-- Cover maintenance SQL as well as API changes. Intermediate versions
-- inside a transaction are invisible to other readers.
CREATE FUNCTION rotate_role_policy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        UPDATE role_policy_versions SET version=gen_random_uuid();
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' THEN
        UPDATE role_policy_versions SET version=gen_random_uuid() WHERE role=OLD.role;
    END IF;
    IF TG_OP = 'INSERT' OR (TG_OP = 'UPDATE' AND NEW.role <> OLD.role) THEN
        INSERT INTO role_policy_versions(role) VALUES (NEW.role)
        ON CONFLICT (role) DO UPDATE SET version=EXCLUDED.version;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER rotate_grant_policy AFTER INSERT OR UPDATE OR DELETE ON role_permissions
    FOR EACH ROW EXECUTE FUNCTION rotate_role_policy();
CREATE TRIGGER rotate_truncated_policies AFTER TRUNCATE ON role_permissions
    FOR EACH STATEMENT EXECUTE FUNCTION rotate_role_policy();

-- A policy targets a role. Preserve the operator and the exact
-- change without requiring a synthetic account in the incident ledger.
CREATE TABLE role_policy_audit (
    sequence BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    actor_id UUID NOT NULL,
    role TEXT NOT NULL,
    previous_version UUID NOT NULL,
    version UUID NOT NULL UNIQUE,
    previous_permissions TEXT[] NOT NULL,
    permissions TEXT[] NOT NULL,
    CHECK (previous_version <> version)
);
CREATE TRIGGER immutable_role_policy_audit
    BEFORE UPDATE OR DELETE OR TRUNCATE ON role_policy_audit
    FOR EACH STATEMENT EXECUTE FUNCTION protect_audit();
