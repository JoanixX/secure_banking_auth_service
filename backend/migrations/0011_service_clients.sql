-- Confidential service identities cannot enter the browser client registry.
CREATE TABLE service_clients (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    application_id UUID NOT NULL REFERENCES applications,
    name TEXT NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    scopes TEXT[] NOT NULL CHECK (
        cardinality(scopes) BETWEEN 1 AND 2
        AND scopes <@ ARRAY['reports:access','reports:incidents']::text[]
    ),
    secret_hash BYTEA CHECK (octet_length(secret_hash) = 32),
    credential_version BIGINT NOT NULL DEFAULT 1 CHECK (credential_version > 0),
    disabled_at TIMESTAMPTZ,
    CHECK ((disabled_at IS NULL) = (secret_hash IS NOT NULL)),
    UNIQUE (application_id, name)
);

-- Keep service events separate from the user incident ledger. No human
-- subject, credential material or complete JWT belongs in these records.
CREATE TABLE service_client_audit (
    sequence BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    client_id UUID NOT NULL REFERENCES service_clients,
    credential_version BIGINT NOT NULL,
    actor_id UUID REFERENCES users,
    action TEXT NOT NULL CHECK (action IN ('registered','rotated','disabled','issued','revoked')),
    jti UUID,
    scope TEXT,
    CHECK ((action IN ('issued','revoked')) = (jti IS NOT NULL)),
    CHECK ((actor_id IS NULL) = (jti IS NOT NULL)),
    CHECK ((action = 'issued') = (scope IS NOT NULL)),
    UNIQUE (jti, action)
);
CREATE INDEX service_client_history ON service_client_audit(client_id, sequence);
CREATE TRIGGER preserve_service_events BEFORE UPDATE OR DELETE OR TRUNCATE ON service_client_audit
    FOR EACH STATEMENT EXECUTE FUNCTION protect_audit();
