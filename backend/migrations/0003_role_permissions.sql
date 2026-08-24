-- Permissions are data, not compiled-in constants: an operator can change what
-- a role may do without a redeploy, and the grants are auditable with a single
-- SELECT. The application caches this table in Redis and drops the cache entry
-- whenever a grant changes.
CREATE TABLE IF NOT EXISTS role_permissions (
    role       TEXT NOT NULL,
    permission TEXT NOT NULL,
    PRIMARY KEY (role, permission)
);

INSERT INTO role_permissions (role, permission) VALUES
    ('user',      'profile:read'),
    ('moderator', 'profile:read'),
    ('moderator', 'users:read'),
    ('moderator', 'sessions:read'),
    ('moderator', 'sessions:revoke'),
    ('admin',     'profile:read'),
    ('admin',     'users:read'),
    ('admin',     'users:write'),
    ('admin',     'sessions:read'),
    ('admin',     'sessions:revoke'),
    ('admin',     'roles:read'),
    ('admin',     'roles:write')
ON CONFLICT DO NOTHING;
