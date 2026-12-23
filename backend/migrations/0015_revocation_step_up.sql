-- A restored Redis challenge must not authorize a second withdrawal, even
-- with a counterless authenticator. Keep the receipt in the audit ledger.
CREATE UNIQUE INDEX one_revocation_per_assertion
    ON security_audit(evidence_id)
    WHERE action = 'passkey.sessions_revoked';
