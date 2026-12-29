# Browser sessions

Open [Account security](http://localhost:3000/account) on the private API
origin. Use an existing invited account or a provisioned administrator. The
same binary serves HTML, CSS, JavaScript and a small backend for frontend
(BFF). This is the identity service's own account portal. Applications that
need delegated access should use the [authorization code flow](oidc.md).

## Setup and walkthrough

1. Start the [private stack](../README.md) and enroll administrators before
   their first sign-in. Use the precise origin in `AUTH_OIDC_ISSUER`, including
   the port. The default uses `http://localhost:3000`. Always use HTTPS outside
   loopback. If a browser rejects Secure cookies on loopback, use local HTTPS.
2. Visit `/account` and enter an email and password or choose
   [Sign in with a passkey](passkeys.md#passwordless-sign-in) after enrollment.
   Administrators enter a fresh six-digit TOTP before either action. Both
   methods share source and account limits once the assertion is verified.
3. Sign in with the same account in a second browser profile. Refresh the
   first profile's device list. Two tabs in one profile share a cookie.
   The name comes from a limited set of browser and platform labels.
   It is a hint, never identity evidence.
4. Choose **Sign out** on the second profile's row and confirm. Its next
   protected request fails. **Sign out** in the header ends the current
   browser session. **Sign out everywhere** also invokes the existing
   account-wide revocation flow, including renewable OAuth sessions.
5. An administrator with directory access can page through users. Revoking
   another user's sessions requires `sessions:revoke` and a registered
   passkey. Choose **Revoke sessions**, review the email and confirm with
   your own device. The portal excludes self and super administrator targets.
6. [Manage passkeys](passkeys.md) with a fresh password check and a new
   administrator TOTP when required. Revoking a passkey ends the sessions
   it opened. Use **Sign out everywhere** for broader withdrawal.

## HTTP contract

All `/bff` requests require `X-BFF: 1` and reject client-supplied authorization
headers. All POST requests require the exact configured Origin. GET checks
Origin when supplied. There is no cross-origin credential sharing. Password
and passkey login can start without a session. Other POST requests need
the session cookie and the `X-CSRF-Token` value returned by `GET /bff/session`.
The page keeps this value in memory. Responses use `Cache-Control: no-store`.

| Method and path | Authorization | Success |
| --- | --- | --- |
| `POST /bff/login` | Email, password and optional `totp` | 204 and a new cookie |
| `POST /bff/passkeys/login/start` | Public challenge request | 200 with options, transaction and temporary cookie |
| `POST /bff/passkeys/login/finish` | Temporary cookie, transaction, assertion and administrator TOTP when required | 204 and a new session cookie |
| `GET /bff/session` | `profile:read` | 200 with `profile`, `current`, `devices` and `csrf` |
| `POST /bff/sessions/{id}/revoke` | Owner of another browser session | 204 |
| `POST /bff/logout` | Current browser | 204 and expired cookie |
| `POST /bff/logout-all` | Current account | 204 and expired cookie |
| `GET /bff/admin/users?limit=9&offset=0` | `users:read` | 200 with a page of users |
| `POST /bff/admin/users/{id}/revoke-sessions/start` | `sessions:revoke` and CSRF | 200 with `transaction` and `publicKey` |
| `POST /bff/admin/users/{id}/revoke-sessions` | `sessions:revoke`, CSRF and fresh assertion | 204 |

Each device exposes a family UUID, display label, creation time, last use and
effective expiration. The UUID cannot authenticate a request. A foreign or
unknown device returns 404. Targeting the current browser through the device
endpoint returns 400. Missing or expired credentials return 401. Origin, CSRF
and permission failures return 403. Login throttling returns 429. A session
lookup timeout, failed pair authentication or Redis outage during resumption
returns 503. Reload after an ambiguous result before attempting another action.

## Administrative step-up

After migration 0015, portal clients must start the challenge with `{}`,
convert `publicKey` using `PublicKeyCredential.parseRequestOptionsFromJSON`
and call `navigator.credentials.get({ publicKey })`. Send the result as
`{transaction, credential: credential.toJSON()}` to the original revocation
route. Both calls require the same active session, exact Origin, BFF header
and CSRF token. An empty submission can no longer revoke sessions.
Sign-in TOTP remains mandatory for administrators. The new device prompt
provides the additional proof for this operation.

Redis binds each 120-second challenge to the issuer, operator, browser
family, role, security epoch, action, target and transaction. Starts share
the [passkey limits](passkeys.md#passwordless-sign-in). A different
session or target cannot consume a challenge. A matching attempt consumes
it before signature verification. The server requires user verification
and a live key belonging to the operator. The device verifies possession
and user presence. The portal displays the target, so a compromised
same-origin script could still misrepresent the request.

PostgreSQL checks both accounts, the live browser and the grant under lock.
It commits the key update, first-party and delegated session withdrawal
and `passkey.sessions_revoked` together. The audit row identifies the
operator and target. The transaction UUID is unique evidence for this
action, even after a Redis restore. This grants no lasting elevation.
An invalid or spent assertion returns 401. Start again for a new operation.

The same commit advances the [account revision](architecture.md#durable-revocation).
A 204 can precede Redis delivery. Any later online authorization reads the
durable revision. A cache miss cannot downgrade a sealed pair.
After a timeout or server error check the audit trail and active sessions
before making another request. A new revocation could affect later logins.
The [bearer API](API.md#administrative-step-up) has separate proof rules.
Self-service sign-out and device removal stay available without a passkey.

## Security and failure boundaries

- The browser holds a random 256-bit `__Host-bank-session` cookie with
  `Path=/`, `Secure`, `HttpOnly`, `SameSite=Strict` and no Domain. Cookie scope
  spans ports on a host. Use a dedicated trusted hostname. The response
  policy restricts scripts, styles and connections to the same origin,
  disables framing and blocks native form submission.
- PostgreSQL stores a SHA-256 handle digest and a sealed access token, claims
  and refresh credential. AES-256-GCM authenticates the pair with a fresh
  96-bit nonce and the raw handle as associated data. Separate HMAC labels
  derive encryption and CSRF keys from `AUTH_MFA_KEY`. Replicas must share
  that root. Replacing it strands both factors and sessions. Independent
  managed keys and a rotation procedure are pending.
- The family ledger uses base64url SHA-256 digests for browser refresh
  credentials. The direct API looks up hexadecimal digests. Browser renewal
  stays inside the service. A transaction-scoped PostgreSQL advisory lock
  serializes access by handle across replicas. The next request within 30
  seconds of access expiry, or after expiry, consumes the current row and
  commits the successor and encrypted replacement together. A retry sees
  the new pair. This does not make an external refresh replay safe.
- Resumption verifies Redis revocation state, active status, role, account
  revision, security epoch, incident status and the live refresh row. The bearer
  middleware verifies the internal JWT. Routes apply permission checks. Each resume updates the idle deadline on the browser and unspent
  refresh row. Sessions expire after 30 minutes idle or 12 hours total.
  There is no background keepalive. The page hides the account at the last
  known deadline. Activity in another tab may extend server-side idle time.
- Revoking a family deletes its encrypted browser record via migration 0012.
  Expired records for an account are also removed on its next browser login.
  Scheduled retention, load tests for the extra writes and audit export
  remain pending. An already authorized request can still finish. No
  end-to-end revocation latency bound has been measured.
- A stolen cookie can still be replayed. Same-origin script execution could
  read the CSRF value and act as the user. CSRF checks and HttpOnly alone
  cannot prevent those attacks. Avoid logging cookies, credentials, request
  bodies or CSRF headers. An unavailable Redis blocks protected use, including
  logout. Retry logout once service is restored.

## Verification

With the [integration services](../README.md#testing) configured, run
`cargo test --locked --test browser` from `backend/`. The suite uses two
routers against PostgreSQL and Redis. It covers renewal races, tampered
ciphertext, CSRF, MFA, device ownership, timeouts by age, revocation,
counter expiry and dependency outages. The walkthrough above exercises the
rendered interface separately.
