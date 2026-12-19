-- Each registration has one callback, one application audience and at most
-- one team. Replacing policy requires a new client and disabling the old one.
CREATE TABLE oauth_clients (
    id UUID PRIMARY KEY,
    application_id UUID NOT NULL REFERENCES applications,
    team_id UUID REFERENCES teams,
    redirect_uri TEXT NOT NULL,
    scopes TEXT[] NOT NULL,
    secret_hash BYTEA CHECK (octet_length(secret_hash) = 32),
    created_by UUID NOT NULL REFERENCES users,
    disabled_at TIMESTAMPTZ
);

CREATE TABLE oidc_keys (
    kid UUID PRIMARY KEY,
    modulus TEXT NOT NULL,
    exponent TEXT NOT NULL,
    sealed_key BYTEA,
    retire_at TIMESTAMPTZ,
    CHECK ((retire_at IS NULL) = (sealed_key IS NOT NULL))
);
CREATE UNIQUE INDEX one_active_signer ON oidc_keys ((true)) WHERE retire_at IS NULL;
