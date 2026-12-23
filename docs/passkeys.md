# Passkeys in the account portal

Users can sign in to the [account portal](browser-sessions.md) with a
discoverable WebAuthn credential. Administrators still need a fresh TOTP.
Password login stays available. Enrollment alone grants no session, changes
no permissions and makes no authentication-strength claim to OAuth clients.
The direct API and OAuth consent screen retain their existing login flows.

## Try the portal

1. Use a private instance with SQLx migrations through 0015 and Redis 6.2 or newer
   for `GETDEL`. The Compose stack uses Redis 7. Open `/account` on the exact
   `AUTH_OIDC_ISSUER` origin. The default is `http://localhost:3000`.
2. Sign in with an existing account. Under **Passkeys**, choose **Add passkey**.
   Name the credential, provide your password again and, for an administrator,
   use a fresh six-digit code. A TOTP step already used to sign in is spent.
3. Complete the device prompt within two minutes. The portal shows the name
   and creation time. **Refresh** reloads the active list. You can register
   up to eight credentials per account and relying party.
4. Sign out. On the login page, leave the email and password blank. For an
   administrator, enter a fresh authenticator code first. Select **Sign in
   with a passkey** and follow the device prompt. Check the new session in
   the device list.
5. Choose **Revoke**, check the name and provide fresh proof again. The
   server retires that credential permanently and ends the browser sessions
   opened with it, including yours if you used it. Other passkeys and
   password sessions stay active. Remove the local copy from
   the device or password manager separately. Use **Sign out everywhere**
   to withdraw sessions if a device was lost.

The relying party ID is the exact DNS host of the configured issuer. The
verified origin includes scheme and port. Use a dedicated HTTPS origin in
production. A numeric loopback address keeps the other portal features
available but disables WebAuthn. Use `localhost` for development.
Plan the RP domain before enrollment. A different RP cannot use an existing
credential. The portal requires the browser's WebAuthn JSON conversion APIs
and a secure context for registration and sign-in.

## Passwordless sign-in

Both requests require `X-BFF: 1` and the exact configured `Origin`. Omit
`Authorization`. Neither request requires an existing session or CSRF token.

| Method and path | JSON input | Success |
| --- | --- | --- |
| `POST /bff/passkeys/login/start` | Send `{}` | 200 with `transaction`, `publicKey` and a temporary cookie |
| `POST /bff/passkeys/login/finish` | `transaction`, `credential` from `PublicKeyCredential.toJSON()` and optional `totp` | 204 with a new `__Host-bank-session` cookie and an expired temporary cookie |

1. Start returns the same kind of challenge for every visitor, without an
   account lookup or a list of credential IDs. The `__Host-bank-passkey`
   cookie is random, Secure, HttpOnly, SameSite=Strict and scoped to `/` for
   120 seconds. Starting again replaces the cookie across tabs in that
   browser profile. Redis limits starts to 30 per peer and 600 per issuer
   per 60-second window. Peers behind a proxy can share a budget.
2. The portal converts `publicKey` with `parseRequestOptionsFromJSON` and
   invokes `navigator.credentials.get({ publicKey })` on explicit selection.
   The browser returns a signed assertion. Redis `GETDEL` consumes the
   attempt bound to the issuer, cookie and transaction before verification.
   A different cookie cannot spend that attempt.
3. The user handle and credential ID select a candidate active key for this
   relying party. The server rejects embedded contexts and checks the exact
   origin. `webauthn-rs` verifies the challenge, relying party, signature,
   user verification and applicable counter checks. Only a verified assertion
   reaches the shared account and source login budgets and administrator MFA.
4. PostgreSQL locks and rechecks the account, updates the still-active key
   only if its previous record matches and the challenge is unexpired, and
   commits the session, unique transaction receipt and `passkey.signed_in`
   audit event together. The receipt prevents a second successful use after
   a Redis restore, even when the authenticator always reports a zero counter.
   Revocation uses the receipt to find the affected refresh families.
   Requests already authorized can finish.

An invalid, expired or spent assertion returns 401. A missing administrator
code can return `mfa_required` after successful signature verification.
Restart with a new challenge and fresh code. A later failed commit can still
consume a TOTP step. Throttling returns 429. Unavailable challenge storage
returns 503. After a lost response check `GET /bff/session` before retrying.
The portal never submits a password automatically after a failed assertion.

## Verification for sensitive actions

[Revoking another account's sessions](browser-sessions.md#administrative-step-up)
requires a new assertion from the signed-in operator. Review the target in
the directory before confirming. The device chooser may offer multiple
accounts. Only a key registered to the current operator can authorize the
request. Sign-in and withdrawal challenges cannot be interchanged.

## HTTP contract

The [BFF header and cookie rules](browser-sessions.md#http-contract) apply.
The routes below require `profile:read` on a live browser session. POST
requires the exact Origin and session-bound CSRF token. The account and browser identity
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
  or discoverability. A non-discoverable credential cannot be used here.
- The `danger-allow-state-serialisation` feature is enabled only to share
  pending registration and login state across server replicas. This state goes
  to trusted Redis exclusively. The registration key binds the operation,
  origin, account, browser family, security epoch and transaction. `GETDEL` consumes it before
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
  passkey because password sign-in remains available.
- Protect Redis and database write access. The service trusts both stores.
  Keep request bodies, authenticator data and temporary state out of logs.
  Retention for retired records and receipts, dedicated failure telemetry, hardware
  attestation policy and lost-factor recovery remain open work.

## Verification

Set the [integration service variables](../README.md#testing) for a disposable
database and Redis. Run from `backend/`.

```bash
cargo test --locked --test browser passkeys
cargo test --locked --test browser passwordless
```

The virtual device suite is opt-in. Install Python Playwright and Chromium
in the test environment. Set `CHROMIUM_PATH` if using a system Chromium
binary. The Rust fixture starts a loopback listener with a temporary port,
creates a synthetic account and invokes the Python driver.

```bash
cargo test --locked --test browser -- --include-ignored
```

The driver exercises mobile enrollment, desktop listing, cancellation,
passwordless login, replay and withdrawal. The administrator scenario waits
for real TOTP windows and checks missing and reused codes before accepting a
fresh one. It also cancels a withdrawal, approves one and attempts to
repeat it after the target signs in again. The Rust fixture checks audit
events and session isolation. A virtual authenticator cannot establish
compatibility with every physical security key or synced provider.
