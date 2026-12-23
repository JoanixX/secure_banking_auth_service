# Passkey enrollment and withdrawal

The [account portal](browser-sessions.md) supports WebAuthn credential
registration, listing and revocation. **Sign-in still requires the existing
password and administrator TOTP policy.** Enrollment grants no session, changes
no permissions and makes no authentication-strength claim to OAuth clients.

## Try the portal

1. Use a private instance with SQLx migration 0013 and Redis 6.2 or newer
   for `GETDEL`. The Compose stack uses Redis 7. Open `/account` on the exact
   `AUTH_OIDC_ISSUER` origin. The default is `http://localhost:3000`.
2. Sign in with an existing account. Under **Passkeys**, choose **Add passkey**.
   Name the credential, provide your password again and, for an administrator,
   use a fresh six-digit code. A TOTP step already used to sign in is spent.
3. Complete the device prompt within two minutes. The portal shows the name
   and creation time. **Refresh** reloads the active list. You can register
   up to eight credentials per account and relying party.
4. Choose **Revoke**, check the name and provide fresh proof again. The
   server retires that credential permanently. Remove the local copy from
   the device or password manager separately. Use **Sign out everywhere**
   to withdraw sessions if a device was lost.

The relying party ID is the exact DNS host of the configured issuer. The
verified origin includes scheme and port. Use a dedicated HTTPS origin in
production. A numeric loopback address keeps the other portal features
available but disables passkey management. Use `localhost` for development.
Plan the RP domain before enrollment. A different RP cannot use an existing
credential. The portal requires the browser's WebAuthn JSON conversion APIs
and a secure context for adding a key.

## HTTP contract

The [BFF header and cookie rules](browser-sessions.md#http-contract) apply.
All routes require `profile:read` on a live browser session. POST requires the
exact Origin and session-bound CSRF token. The account and browser identity
come from middleware. Requests use JSON and the existing 8 KiB BFF body limit.

| Method and path | Input | Success |
| --- | --- | --- |
| `GET /bff/passkeys` | No body | 200 with `enabled`, `passkeys` and the active limit when enabled |
| `POST /bff/passkeys/register/start` | `label` and `proof` | 200 with a transaction UUID and `publicKey` creation options |
| `POST /bff/passkeys/register/finish` | `transaction` and `credential` from `PublicKeyCredential.toJSON()` | 201 with the new summary |
| `POST /bff/passkeys/{id}/revoke` | Proof object directly | 204 |

A summary contains only `id`, `label` and `created_at`. The management ID is
a server UUID. Start accepts a trimmed name of 1–64 characters and the
following payload shape.

```json
{
  "label": "Work laptop",
  "proof": {
    "password": "<current password>",
    "totp": "<fresh code for administrators>"
  }
}
```

Omit `totp` for a standard user. Proof checks share the login rate limits.
A rejected password or code can return 401 while the browser session stays
valid. An invalid or expired transaction returns 400. Missing CSRF returns
403. A foreign, missing or retired management ID returns 404 after proof.
A duplicate credential or full account returns 409. If confirmation is
ambiguous, refresh the list before starting another registration.

## Trust boundaries

- `webauthn-rs` generates challenges and validates registration responses
  against the RP, origin, challenge and required user verification. The page
  requests a discoverable credential. The service uses attestation preference
  `none`. Registration cannot certify hardware protection, biometric modality
  or discoverability. Passwordless sign-in will need a separate assertion
  ceremony with live revocation checks.
- The `danger-allow-state-serialisation` feature is enabled only to share
  pending registration state across server replicas. This state goes to
  trusted Redis exclusively. The key binds the operation, origin, account,
  browser family, security epoch and transaction. `GETDEL` consumes it before
  credential verification. A matching invalid response spends the attempt.
  A different session cannot consume it. TTL and a server deadline bound
  validity to 120 seconds. Redis failure blocks the operation.
- PostgreSQL locks the account, rechecks its active status, role, epoch and
  live browser, and enforces the limit at insertion. A unique credential ID
  prevents reassignment, including after revocation. The transaction UUID
  becomes the primary key, preventing a second successful commit if Redis
  restores old state. The database stores the library's public credential
  record. Private keys and local verification data stay with the authenticator.
- The same transaction appends `passkey.registered` or `passkey.revoked`
  to `security_audit` using the management UUID as evidence. An incident
  security epoch change retires all live keys with a null actor. Recovery
  cannot reinstate them. Account owners can remove their last optional
  passkey because existing sign-in methods remain mandatory.
- Protect Redis and database write access. The service trusts both stores.
  Keep request bodies, authenticator data and temporary state out of logs.
  Retention for retired records, dedicated failure telemetry, hardware
  attestation policy and lost-factor recovery remain open work.

## Verification

Set the [integration service variables](../README.md#testing) for a disposable
database and Redis. Run from `backend/`.

```bash
cargo test --locked --test browser passkeys
```

The virtual device test is opt-in. Install Python Playwright and Chromium
in the test environment. Set `CHROMIUM_PATH` if using a system Chromium
binary. The Rust fixture starts a loopback listener with a temporary port,
creates a synthetic account and invokes the Python driver.

```bash
cargo test --locked --test browser passkeys -- --include-ignored
```

The driver exercises mobile enrollment, duplicate delivery, desktop listing,
cancellation and withdrawal. The Rust fixture verifies the audit trail and
deserializes the persisted credential. A virtual authenticator cannot establish
compatibility with every physical security key or synced provider.
