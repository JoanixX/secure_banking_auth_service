-- One current invitation per address. Reissuing replaces both the ID and
-- digest so a delayed cancellation cannot affect a replacement invitation.
CREATE TABLE invitations (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    token_hash TEXT NOT NULL UNIQUE,
    issued_by UUID NOT NULL REFERENCES users(id),
    issued_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoked_by UUID REFERENCES users(id),
    CHECK (consumed_at IS NULL OR revoked_at IS NULL),
    CHECK ((revoked_at IS NULL) = (revoked_by IS NULL))
);
