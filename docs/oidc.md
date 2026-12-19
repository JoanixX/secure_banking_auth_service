# Delegated access and sign-in

The private identity API supports an OAuth 2.0 authorization code flow with
S256 PKCE. Request `openid` to also receive an ID token. The public portfolio
runner has no client, consent, token or discovery endpoints. This is a limited
OpenID Connect profile with explicit consent on each sign-in.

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
  membership, user status, role, incident epoch and Redis version. A missing
  live session denies access. The decision has a three-second timeout.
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

The profile omits delegated refresh, offline access, client credentials,
dynamic registration, SSO cookies, silent authentication, optional OIDC
request parameters and certification. First-party refresh tokens remain
private to the existing session API. Client-bound refresh rotation, a browser
backend, durable revocation across failover and independent audit export
remain separate work.

Run `cargo test --locked --test oidc` in `backend/` with the
[integration test services](../README.md#testing) enabled. The suite exercises
the HTTP router, independent verifier, PostgreSQL and Redis across two instances.
