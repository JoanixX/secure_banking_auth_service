# Delegated access and sign-in

The private identity API supports OAuth 2.0 authorization codes with S256 PKCE
and optional rotating refresh tokens. Request `openid` to also receive an ID token. The public portfolio
runner has no client, consent, token or discovery endpoints. This is a limited
OpenID Connect profile with explicit consent on each sign-in.
For service identities see [client credentials](service-clients.md).

## Client registration

A signed-in `super_admin` with MFA can call
`POST /api/v1/admin/applications/{application_id}/clients`. The application
must already exist. Send a first-party bearer token and a JSON body.

```json
{
  "redirect_uri": "https://ledger.example/callback",
  "confidential": true,
  "team_id": "18944048-6362-4454-8dfd-47eba3a33f47",
  "scopes": ["openid", "email", "payments:read"]
}
```

The 201 response contains `client_id`, `audience` and `grant_types`.
Confidential clients also receive a random 256-bit `client_secret` once.
Keep it on the client server. PostgreSQL retains its SHA-256 digest.
A public client has no secret. Use one registration per callback, with
a canonical HTTPS URL, explicit path and no credentials, query or fragment.
HTTP is allowed only on localhost, 127.0.0.1 or [::1] for development.
The server compares the exact registered string at both steps.

| Requested scope | Additional requirement | Result |
| --- | --- | --- |
| `offline_access` | Another scope, `prompt=consent` and explicit approval | Rotating refresh token bound to one client session |
| `openid` | A fresh nonce | ID token and UserInfo subject |
| `email` | `openid` | Email on UserInfo without any assertion of verification |
| `payments:read` | Registered team in the application and live viewer or approver role | Read permission check |
| `payments:approve` | Registered team in the application and live approver role | Approval permission check |

The registration is a ceiling. Every requested scope must be registered and
unique. Identity-only clients may omit `team_id`. Authentication alone conveys
no team grant. Approval does not imply the client requested read access.
An administrator can disable a client with
`POST /api/v1/admin/applications/{application_id}/clients/{client_id}/disable`
(204). Register a replacement for any change of policy, callback or secret.

## Browser and client exchange

1. Pin the expected issuer. The service reads `AUTH_OIDC_ISSUER` at startup
   and defaults to `http://localhost:3000`. Use a canonical HTTPS origin with
   no path or trailing slash outside loopback. Discovery at
   `GET /.well-known/openid-configuration` returns that fixed issuer and its
   endpoint URLs. Reject mismatches before following any metadata.
2. Generate independent random values for state, nonce and verifier. Retain
   them server-side bound to the initiating browser session. A verifier has
   43–128 unreserved ASCII characters. Encode SHA-256 of its ASCII bytes
   as unpadded base64url to obtain the challenge.
3. Navigate to `GET /oauth/authorize`. URL-encode the following parameters.
   Use a single space between scopes. Include `nonce` exactly when requesting
   `openid`. State and nonce each accept 1–256 visible ASCII characters.
   Use at least 128 bits of randomness for each.

```text
response_type=code
client_id=<registered UUID>
redirect_uri=https://ledger.example/callback
scope=openid email payments:read
state=<browser correlation value>
nonce=<ID token correlation value>
code_challenge=<S256 challenge>
code_challenge_method=S256
```

4. The identity service renders the application name, callback, team and
   permissions. Only the issuer receives the password and optional TOTP.
   The browser posts the decision with a one-use hidden value, matching
   HttpOnly cookie and matching Origin. HTTPS uses a Secure `__Host-` cookie.
   The pending request expires after five minutes. A new consent page in the
   same browser supersedes the previous cookie. Restart after a failed login.
5. The 303 redirect carries `state`, `iss` and either `code` or
   `error=access_denied`. Verify the state against the initiating session once
   and compare the exact issuer before exchanging the code. Keep the callback
   free of third-party scripts. Suppress query logging and immediately remove
   the parameters from browser history. Invalid authorization requests fail
   locally without redirecting.
6. Within 60 seconds send `POST /oauth/token` using
   `application/x-www-form-urlencoded`. Send `grant_type=authorization_code`,
   `code`, `redirect_uri` and `code_verifier`. Public clients must include
   `client_id`. Confidential clients send HTTP Basic with the client ID and
   secret. Neither client type sends the user's password. This profile targets
   native and server-side exchanges and provides no cross-origin browser API.

The JSON response contains `access_token`, `token_type=Bearer`, `expires_in=300`,
`scope` and, for OpenID requests, `id_token`. Token responses prohibit caching.
Errors include `invalid_client` (401), `invalid_grant` (400) and
`temporarily_unavailable` (503). Start a new authorization after an uncertain
exchange. A valid duplicate can invalidate the first response.

## Optional offline access

Existing registrations remain code-only. For a renewable session, include
`offline_access` in both the registration and the authorization request.
The registration response will advertise `authorization_code` and
`refresh_token`. Add `prompt=consent` to the browser request. For example,
use `scope=openid email offline_access` with a fresh nonce. The consent screen
shows the maximum duration and inactivity limit. Omitting the offline scope
keeps the sign-in short-lived even when the client can request renewal.

The initial exchange returns an additional opaque `refresh_token`. Store it
in a backend secret store or protected native storage. Keep it out of URLs,
logs and browser storage. Send a form to `POST /oauth/token` with the same
client authentication as for code exchange. A public client sends the
following fields. A confidential client can omit `client_id` when using Basic.

```text
grant_type=refresh_token
client_id=<registered UUID>
refresh_token=<current credential>
```

Omit `scope` or repeat the original scope string exactly. A change requires
fresh consent. Mixing code exchange fields with refresh is rejected. The
response contains a new access token and a new refresh token. The session ID,
subject, original authentication time and scope stay fixed. Each access JWT
has a fresh identifier. Renewal issues no new ID token and conveys no fresh
proof of user presence.

- Serialize refreshes per session and atomically replace the stored token.
  If a response is lost, restart authorization. A delayed retry and a stolen
  credential can look identical. Reuse of a spent token revokes the entire
  session, including the winning successor and online access. Other sessions
  remain independent. Invalid client credentials and wrong-client requests
  cannot spend the token.
- The idle window is 24 hours. Successful rotation extends it up to an
  immutable absolute deadline of seven days or the shorter configured
  `AUTH_REFRESH_TOKEN_EXPIRATION_DAYS` lifetime. Even the final access JWT
  expires by that deadline. PostgreSQL stores only SHA-256 digests of random
  credentials, keeps spent entries for replay detection and locks the family
  during rotation. The old digest is marked spent and a single successor is
  inserted in one transaction. A failure after commit requires fresh consent
  if the client did not receive the successor.
- To disconnect a client session send `POST /oauth/revoke` as a form with
  `token=<refresh token>` and optionally `token_type_hint=refresh_token`.
  Authenticate as for exchange. Any generation identifies the family.
  Valid clients receive an empty 200 for unknown, foreign and previously
  revoked tokens too. For browser registrations this endpoint accepts only refresh credentials.
- Online access and renewal require a live Redis marker and an unrevoked
  PostgreSQL family. Global logout, client disablement, incident suspension
  and permission withdrawal invalidate affected families. Reinstating a
  payment grant cannot restore prior offline payment access. The audit trail
  records a family UUID and reason without the credential. An eligible
  [replay review](incident-api.md) is routed to the registered team.
- First-party refresh credentials stay on `/api/v1/auth/refresh`. Clients
  cannot exchange them at the OAuth token endpoint. First-party single-device
  logout and the administrative session list remain specific to that API.

## Verification and containment

- Fetch `GET /oauth/jwks` from the pinned issuer. Use the public key identified
  by `kid` and require RS256. Refresh the key set on an unknown ID with bounded
  retries. Validate the ID token signature, issuer, exact client audience,
  expiry, issue time and stored nonce. Check `at_hash` against the unpadded
  base64url encoding of the first 16 bytes of SHA-256 of the access token.
  Use the pair of issuer and subject as the stable identity.
- Send only a delegated `at+jwt` bearer to `GET` or `POST /oauth/userinfo`.
  Require the returned `sub` to match the ID token. A first-party HS256 access
  token and an ID token are both rejected. The reverse boundary also applies
  to `/api/v1`.
- For payment decisions, call `POST /oauth/applications/{app}/teams/{team}/check`
  with the access bearer and JSON `{"permission":"payments:read"}` or
  `{"permission":"payments:approve"}`. A 204 authorizes the named action for
  this team. The resource must still check the payment's team and separation
  of duties. This endpoint performs no money movement.
- The access audience is `urn:bank:application:{application_id}`. Online checks
  compare it with the active client, requested team, granted scopes, live
  membership, user status, role, incident epoch and the current PostgreSQL
  [account revision](architecture.md#durable-revocation). A stale account
  mirror can be repaired. A missing Redis live session denies access.
  The decision has a three-second timeout.
  Offline verification alone cannot observe replay, logout, grant edits,
  client disablement or suspension. Never use it alone for sensitive actions.
- A super administrator can rotate signing keys via
  `POST /api/v1/admin/oidc/keys/rotate`. PostgreSQL serializes rotation and first
  use across instances. It stores the active private key wrapped with AES-GCM
  under a domain-separated key derived from `AUTH_MFA_KEY`. All instances
  require the same root. Planned rotation clears the old sealed value and
  publishes its public key for six minutes. Backups can still hold old keys.
  Use separate managed key custody and emergency withdrawal procedures before
  production. Root compromise affects both MFA and signing key protection.

## Failure behavior and remaining work

Authorization starts have shared one-minute budgets of 120 per client and
600 overall. Password checks share account, peer and hashing limits with
first-party login. The provider stores browser transactions and code grants
under digests in Redis. An atomic script consumes a code and marks its session
live. A matching replay removes the live marker and emits a warning. Wrong
bindings cannot consume the original grant. Losing Redis state forces fresh
sign-in. Restoring stale state could restore a consumed code or retired session.
Single-primary Redis semantics do not establish safety across failover.

The interactive profile omits dynamic registration, SSO cookies,
silent authentication and certification. The [account portal](browser-sessions.md)
uses a first-party cookie. It cannot skip consent or authorize an OAuth
exchange. Backends for delegated applications, sender-bound credentials,
renewal rate limits, expired-family cleanup, failover testing
and independent audit export remain separate work. Public clients depend
on refresh token possession and rotation for replay detection. A stolen
credential can be used before the first conflicting exchange.

Run `cargo test --locked --test oidc` in `backend/` with the
[integration test services](../README.md#testing) enabled. The suite exercises
the HTTP router, independent verifier, PostgreSQL and Redis across two instances.
