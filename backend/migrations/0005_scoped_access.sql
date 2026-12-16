-- Deployment provisions super administrators explicitly. Existing accounts
-- keep their current platform roles during the upgrade.
INSERT INTO role_permissions (role, permission) VALUES
    ('super_admin', 'profile:read'),
    ('super_admin', 'users:read'),
    ('super_admin', 'users:write'),
    ('super_admin', 'sessions:read'),
    ('super_admin', 'sessions:revoke'),
    ('super_admin', 'roles:read'),
    ('super_admin', 'roles:write');

CREATE TABLE applications (
    id UUID PRIMARY KEY,
    name TEXT UNIQUE NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100)
);

CREATE TABLE teams (
    id UUID PRIMARY KEY,
    application_id UUID NOT NULL REFERENCES applications(id),
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    UNIQUE (application_id, name)
);

CREATE TABLE team_members (
    team_id UUID NOT NULL REFERENCES teams(id),
    user_id UUID NOT NULL REFERENCES users(id),
    is_manager BOOLEAN NOT NULL,
    PRIMARY KEY (team_id, user_id)
);

-- A member has at most one responsible manager per team. Removing either
-- membership also retires the assignment and its application grant.
CREATE TABLE team_assignments (
    team_id UUID NOT NULL,
    manager_id UUID NOT NULL,
    subject_id UUID NOT NULL,
    access_role TEXT NOT NULL DEFAULT 'none' CHECK (access_role IN ('none', 'viewer', 'approver')),
    PRIMARY KEY (team_id, subject_id),
    CHECK (manager_id <> subject_id),
    FOREIGN KEY (team_id, manager_id) REFERENCES team_members ON DELETE CASCADE,
    FOREIGN KEY (team_id, subject_id) REFERENCES team_members ON DELETE CASCADE
);

CREATE INDEX team_assignments_manager ON team_assignments (team_id, manager_id);
CREATE INDEX team_members_user ON team_members (user_id);

-- Re-enabling a user or returning to the user role requires fresh delegation.
CREATE FUNCTION clear_team_memberships() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM team_members WHERE user_id = NEW.id;
    RETURN NEW;
END;
$$;
CREATE TRIGGER retire_team_access AFTER UPDATE OF role, is_active ON users
    FOR EACH ROW WHEN (NEW.role <> 'user' OR NOT NEW.is_active)
    EXECUTE FUNCTION clear_team_memberships();
