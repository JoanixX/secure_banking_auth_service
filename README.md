# Secure Banking Auth Service

A token-based identity service in Rust for a microservice estate, built on Axum
with PostgreSQL and Redis. It issues short-lived access tokens against rotating
refresh tokens, enforces per-endpoint permissions, and can withdraw a session
that has already been granted.

[![CI](https://github.com/JoanixX/secure_banking_auth_service/actions/workflows/ci.yml/badge.svg)](https://github.com/JoanixX/secure_banking_auth_service/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

For application integration, see the [OAuth 2.0 and OpenID Connect guide](docs/oidc.md).
The private API now handles authorization codes with S256 PKCE, explicit consent,
RS256 signing, discovery, UserInfo and live payment permission checks.
Applications can request [offline access](docs/oidc.md#optional-offline-access)
with explicit consent. Each refresh rotates a client-bound credential, with
24 hours of inactivity and an absolute limit of up to seven days.

[Service clients](docs/service-clients.md) can authenticate with OAuth client
credentials to read application-level access and incident counts. Each service
has its own scope ceiling, secret version and five-minute bearer tokens.

The private [account portal](docs/browser-sessions.md) at `/account` supports
administrator MFA, browser session review and revocation. A same-origin
backend rotates the encrypted token pair on the server. JavaScript receives
the profile and a CSRF value. The session cookie is HttpOnly.
With a [registered passkey](docs/passkeys.md#passwordless-sign-in), users
can sign in to the portal without entering an email or password. Administrators
still need a fresh TOTP. Adding or revoking a key requires a fresh password
check. Revocation ends the sessions opened with that key.

## Run the portfolio demo

Use the [isolated deployment](deploy/README.md) to host the visitor interface
on a dedicated VM. It runs real token replay and logout scenarios with
disposable accounts. The browser receives six redacted results and can
simulate the team suspension threshold. The private identity API, test inbox
and administrative forms stay outside the public deployment.

See [incident response](docs/incident-api.md) for the authenticated workflow,
including the escalation deadline, vote rules, evidence and recovery process.

## Security model

The runnable baseline is a Rust/Axum portfolio demo with PostgreSQL, Redis and
Docker. New accounts require an administrator invitation. Administrators also
need a time-based one-time password (TOTP) at sign-in. The [identity design](docs/design/identity.md) specifies the target
invitation and multi-client flows. The [incident design](docs/design/incidents.md)
defines escalation, revocation and recovery. The [file map](docs/design/scaffolding.md)
explains existing and proposed responsibilities and their verification order.

### Threat model and audit

Assume public endpoints receive credential stuffing and brute-force attempts,
bearer credentials can leak, and legitimate users can attempt cross-team access.
Treat client applications, resource APIs, privileged operators and the
notification provider as separate trust boundaries. An unavailable or stale
authorization dependency can invalidate a decision even when signature
verification succeeds.

| Threat or requirement | Current behavior | Pending design work |
| --- | --- | --- |
| Password guessing and enrollment abuse | Argon2id, bounded login hashing, shared account and IP limits, administrator TOTP and one-time invitations. | Verify addresses, protect other endpoints and reduce reliance on passwords. |
| Unauthorized credential enrollment | Fresh password and administrator TOTP, single-use WebAuthn state, exact origin, device verification and audited revocation on incident suspension. | Define recovery rules and test physical authenticators. |
| Passkey assertion replay or device loss | Browser-bound 120-second challenge, atomic Redis consumption, PostgreSQL transaction receipts and revocation of linked sessions. | Test synced providers and define receipt retention. A stolen session cookie remains usable until expiry or withdrawal. |
| Stolen operator session | Fresh WebAuthn assertion for portal directory revocation. Fresh operator proof for bearer writes to account privileges, invitations, memberships and grants. | Passwords remain replayable. Protect clients against phishing and same-origin script compromise. |
| Browser session theft or forgery | Secure, HttpOnly, Strict cookie, exact Origin on writes, session-bound CSRF and encrypted server-side tokens. Idle limit of 30 minutes and absolute limit of 12 hours. | Cookie replay and same-origin script abuse remain possible. Isolate keys and test revocation under load. |
| Refresh theft or replay | Hashed single-use refresh tokens, atomic rotation and family revocation. A concurrent duplicate can terminate the family. | Serialize refresh on the client, require reauthentication on ambiguous replay, and evaluate sender binding before permitting retry recovery. |
| Access theft and stale decisions | First-party HS256 JWTs default to 15 minutes. Delegated RS256 access tokens require a live Redis session and expire in five minutes. PostgreSQL enforces individual first-party denials, account revisions and incident epochs. | An unspent refresh credential can still issue tokens after bearer-only logout. Test containment across regions and in-flight writes. |
| Cross-application or delegated privilege | Delegated tokens bind client, application audience and scope. Code exchange requires S256 PKCE. Online checks enforce current team grants and durable offline session revocation. | Object-level checks in resource services, sender binding and durable replay protection across failover. |
| Service credential theft | Separate service identities, report audiences, issuance budgets, secret rotation and online token revocation. | Sender binding, coordinated rotation without interruption and audit retention. |
| Incident handling and audit | PostgreSQL incident history, a priority test inbox, reauthenticated voting, durable suspension and assisted password recovery. | Independent evidence verification, immutable export, production delivery and formal retention. |

The design work makes the intended controls and rollout gates reviewable.
Implementing those controls changes persisted state, client contracts and
administrative workflows and is deferred to later changes. The trade-offs are
explicit: online revocation reduces exposure and adds an availability
dependency, while strict refresh reuse handling contains ambiguous replay at
the cost of reauthentication after a lost response.

### Refresh reuse and incident review

First-party refresh tokens are opaque 32-byte random strings. The family
ledger stores SHA-256 digests. The account portal also keeps an encrypted
copy of its current pair so it can renew the session without exposing tokens
to the page. A sign-in opens a **family**. Each refresh consumes one token
and issues its successor in the same family. Each token is
exchangeable exactly once.

That single-use rule is what turns theft into a detectable event. If an attacker
copies a refresh token, one of two things happens: they use it and the real
user's next refresh presents an already-consumed token, or the real user uses it
first and the attacker's attempt does. Either way the service sees one token
exchanged twice. An accidental retry can also cause this event.

The service cannot identify which party has the stolen credential. It
closes the family and advances the account revision. Both presenters must
authenticate again to replace that chain.
For a single assigned team, a replay also requests manager review.
Other standalone first-party refresh families can still renew if the account
remains active. The revision change retires outstanding user access tokens,
browser sessions and delegated grants. Replaying a family that is already
closed cannot advance the revision again.

PostgreSQL serializes rotation with a conditional
`UPDATE ... WHERE used_at IS NULL` inside a transaction. Two simultaneous
refreshes of the same token cannot both succeed. The losing request triggers
reuse handling.

### An access token can be withdrawn before it expires

On every protected request, PostgreSQL checks the account, role and
`security_epoch` in addition to Redis revocation checks. Suspension and
recovery both advance the epoch. An old JWT cannot regain access following
recovery, even after Redis loses its state.

A JWT is a signed statement about the past, and its holder cannot be made to
forget it. That is the well-known cost of stateless tokens, and it is why every
access token carries session claims including `jti`, `rev` and `mfa_verified`.

`jti` identifies one first-party JWT. Signing out with `{}` denies that
bearer and leaves refresh credentials usable. To end a device session, send
its refresh token too. PostgreSQL commits the denial, the matching family
withdrawal and the audit together. Redis can reject a known token early.
Losing its copy cannot restore a [durably denied bearer](docs/architecture.md#individual-logout).

`rev` must equal the current PostgreSQL account revision. The service
commits the revision, session withdrawals, audit and a pending Redis update
together. Every instance checks PostgreSQL even when Redis has a cached
revision. A lost update or an empty cache cannot restore account-wide access.
See [delivery, failure handling and rollout](docs/architecture.md#durable-revocation).

| Event | Effect |
|---|---|
| Sign out | The current access token is denied; the presented chain is closed. |
| Sign out everywhere | Every chain closes and every live access token is refused. |
| Password change | Same as above. This is what a user does when they believe someone else has their credentials, so it has to reach sessions opened with them. |
| Role change | The demoted user's tokens still assert the old role, so they are retired rather than left to expire. |
| Deactivation | A disabled account that keeps a working token is not disabled. |
| Reuse detected | The family is burned and the version incremented. |

A counter is used rather than a "reject anything issued before now" timestamp
because `iat` has one-second resolution: a token minted in the same second as
the revocation falls on an ambiguous side of the boundary. The first
implementation here did use a timestamp, and the test suite caught it as an
intermittent failure. A counter has no boundary to fall on the wrong side of.

### Permissions are checked per endpoint, and are data

Global permissions use a route guard. For example, changing a platform role
requires `users:write` before the service checks the target account.

```rust
.route(
    "/admin/users/:id/role",
    patch(admin::update_role).route_layer(guard!(state, Permission::UsersWrite)),
)
```

Authentication runs before authorization. The global role travels in the JWT.
Every global permission check reads the role's current policy version from
the PostgreSQL primary. Redis can serve only a matching authenticated snapshot.
For example, withdrawing `users:read` from moderators blocks the next directory
check with the same JWT across upgraded instances. A delayed cache write
can populate only the old version. See the [consistency and rollout rules](docs/architecture.md#roles-in-the-token-permissions-outside-it).
Application access uses the authenticated subject and live PostgreSQL data.

**Global policy editor upgrade.** Read `GET /api/v1/admin/roles` and keep
the target role's `version` alongside the displayed permissions. The
[replacement endpoint](docs/API.md#permissions) now requires that UUID as
`expected_version`. If another operator withdrew a grant, an older form
receives `409 policy_conflict` before it can restore access. Reload, review
the changes and submit with fresh proof. Legacy requests without the field
return `400`. This uses migration `0019` and requires no new schema change.

### Fresh verification for sensitive writes

A moderator can inspect the user directory with a live session. To end
someone else's sessions in the [portal](docs/browser-sessions.md#administrative-step-up),
the moderator must confirm the selected account with a registered passkey.
The proof is valid once for that browser, action and target. PostgreSQL
commits a unique audit record and session withdrawal together. Redis delivery
can finish asynchronously after the operator receives success.

**Upgrade from 0017.** Apply SQLx migration 0018 on every installation.
Existing JWTs keep their wire format. Follow the [cutover procedure](docs/architecture.md#upgrade-through-migration-0018)
to protect earlier sign-outs that were recorded only in Redis.

**Upgrading from 0016 or earlier.** Drain old instances before SQLx migration 0017.
Discard cached access tokens. Browser users sign in again and OAuth clients
need fresh consent. Valid standalone first-party refresh tokens can rotate.
Refresh cached portal pages and update [bearer clients](docs/API.md#administrative-step-up).
Changing a global role, account status, permissions, team membership,
assignments or application access requires the operator's current password
in `proof`. The same applies to revoking sessions and issuing, replacing or
cancelling an invitation. Administrators must also provide an unused TOTP
per write. These requests share sign-in limits and confer no persistent
elevation. Reads, permission checks and creating an empty application or
team keep their existing authorization rules.

Migration 0016 records invitation and team changes in `security_audit` in
the same transaction as the write. The [audit reference](docs/API.md#delegation-audit)
describes the identifiers and action names. Remove old writers before
enabling these routes. They can accept requests without the new proof.

### Delegate five of seventeen accounts

A `super_admin` creates an application and team, appoints a manager and
enrolls 17 members in a single batch. The administrator assigns five member
IDs to that manager. Only those five appear in the manager's roster.
The manager can grant `viewer` or `approver`, or withdraw access with `none`,
for all five in one request with one password check. Including an unassigned
sixth member returns 403 and rolls back the entire batch, including its
audit records. Removing an assignment withdraws access even for an already
issued token.

The [API contract](docs/API.md#application-and-team-access) lists the available
operations. Try the [HTTP walkthrough](docs/scoped-access.http) or run
`cargo test --locked --test scoped_access` with the integration variables
below to exercise the 5-of-17 case, conflicting assignments and concurrent
withdrawal. The payment permission check returns an authorization decision.
A downstream payment service would still have to enforce the decision and
check the actual resource.

### Passwords, and what the sign-in endpoint does not reveal

Passwords are hashed with **Argon2id** and a per-password random salt. Argon2id
is memory-hard, so an attacker with a GPU or an ASIC pays for memory bandwidth
per guess rather than only for arithmetic; bcrypt's small fixed working set is
what makes it comparatively cheap to parallelize. All of it sits behind one
module, so changing the algorithm is a one-file change.

Sign-in also refuses to be an account-enumeration oracle. An unknown address and
a wrong password return the same status and the same error code, and the unknown
path still verifies against a decoy hash so the two do not differ measurably in
time either. The `User` entity marks `password_hash` as `skip_serializing`, and
responses are built field by field from an explicit DTO rather than by
serializing the entity, so a hash cannot reach a client even by accident.

### Administrator sign-in and detection

The `admin` and `super_admin` roles require TOTP on every new login. An
operator verifies the administrator independently and provisions a random
160-bit seed through a private terminal. PostgreSQL stores the seed encrypted
with AES-256-GCM and the account UUID as associated data. Protect the
independent encryption key and its backup separately from the database.

The first successful login confirms setup. The server accepts six digits
using SHA-1 and 30-second steps with one step of clock drift in either
direction. A conditional PostgreSQL update consumes the step once across
replicas. Older steps stay invalid. A dropped response may require waiting
for a new code. A verified session can rotate without another code.
Ordinary users, moderators and team managers without a global administrator
role keep their existing login flow. Review permissions before delegating
sensitive actions to these roles.

Redis reserves capacity before account lookup and Argon2 verification.
Each 60-second window starts on the first attempt. Five attempts per
normalized account and thirty per socket IP are allowed, including successful
attempts. Denials return `429` with `Retry-After` in seconds. A Redis failure
or saturation of the four concurrent login hash slots per instance returns
`503`. The limiter uses a single Redis instance. It ignores forwarding headers,
so users behind a proxy can share the same IP budget. Rate limits can also
delay a legitimate login during an attack.

Keep warning-level events enabled (`RUST_LOG=info` in Compose).
Watch for `login_account_burst` and `login_source_burst` at the first excess
attempt per window. Redis keys and burst logs use keyed pseudonyms derived
from the signing secret. Rotating that secret resets the budgets. Investigate
`totp_invalid` and `totp_replay_or_stale` by user ID, and
`login_limit_unavailable` as a service incident. A duplicate can be a retry.
These signals alone do not prove theft or trigger suspension.

### Tokens are only accepted by the service they were addressed to

Verification requires `iss` and `aud` rather than using
`Validation::default()`, which checks only signature and expiry. Without that, a
token minted by any peer service sharing the HMAC secret would be accepted here.

### Failing closed

- The process refuses to start on a JWT secret shorter than 32 characters.
- It pings Redis before binding a listener. Revocation is checked on every
  authenticated request, so a service that started without Redis would be one
  that silently accepts revoked tokens.
- Revocation lookup failures return `500`. Login limiter failures return `503`.
- Migrations run before the listener binds, so the process either serves against
  the schema it expects or does not serve.
- Internal error causes are logged and never returned in a response body.

## API

Full endpoint reference, request and response shapes, permissions and status
codes: **[docs/API.md](docs/API.md)**.

An executable walkthrough of the entire flow — invite, register, sign in, reach a
protected resource, rotate, reuse a spent token, revoke, and confirm the
revocation holds — is in **[docs/api.http](docs/api.http)**, runnable with the
VS Code REST Client or the JetBrains HTTP client.

Design notes and the trade-offs behind the structure are in
**[docs/architecture.md](docs/architecture.md)**.

## Quick start

```bash
# Private development only. Keep any existing keys.
if [ ! -e .env ]; then
  (umask 077
   {
     printf 'AUTH_JWT_SECRET=%s\n' "$(openssl rand -hex 32)"
     printf 'AUTH_MFA_KEY=%s\n' "$(openssl rand -hex 32)"
     printf 'AUTH_BOOTSTRAP_ADMIN_EMAIL=admin@bank.example\n'
     printf 'AUTH_BOOTSTRAP_ADMIN_PASSWORD=%s\n' "$(openssl rand -hex 24)"
   } > .env)
fi
docker compose up --build -d
```

For an existing `.env`, configure independent JWT and MFA keys and both
bootstrap variables before starting a fresh installation. There is no
default administrator password. Use a password manager for the private
bootstrap password. Remove both bootstrap values after enrollment.

The private stack starts PostgreSQL, Redis, Mailpit, the API and browser demo. Migrations
apply on startup, and a super administrator is created from
`AUTH_BOOTSTRAP_ADMIN_EMAIL` and `AUTH_BOOTSTRAP_ADMIN_PASSWORD` if the address
is not already registered.

- API: `http://localhost:3000`, routes under `/api/v1`
- Health: `http://localhost:3000/health`
- [Account portal](docs/browser-sessions.md) at `http://localhost:3000/account`
- API flow demo at `http://localhost:8080`
- Isolated Mailpit inbox: `http://127.0.0.1:8025`

### Enroll an administrator

If you already have a `.env` file, set `AUTH_MFA_KEY` to the output of
`openssl rand -hex 32` **before starting the backend**. Preserve the same
key across restarts and replicas. Replacing it makes existing factors
unreadable. Keep both secrets out of source control.

After the API is healthy, run this once per active administrator in a
private, unrecorded terminal.

```bash
docker compose exec backend secure_auth_service enroll-mfa
```

Enter the verified email (`admin@bank.example` for the local demo). Add the
displayed key manually to the administrator's authenticator app using
time-based mode. Keep the key private. Complete the first sign-in within ten
minutes using the current code. An expired, unconfirmed setup can be replaced
by rerunning the command. An active factor cannot be printed again or replaced
by this command. Plan for device loss before enabling this demo.

### Upgrade existing deployments

Back up PostgreSQL and stop all older API instances. Apply migrations
`0007_incidents.sql` and `0008_incident_notifications.sql` together on startup.
Legacy tokens and refresh rows start at epoch zero. Existing team memberships
receive the migration timestamp as their initial join time. Review the
[incident contract](docs/incident-api.md) before enabling team reports.
The development stack binds all host ports to loopback. Mailpit is isolated
on a private network. Other deployments queue messages unless an approved
test mailbox is configured.

Set the new encryption key first. Stop old instances before deploying
migration `0006_admin_mfa.sql`. Older binaries can still issue password-only
sessions. On upgrade this API rejects existing administrator access and
refresh tokens without MFA proof. Enroll existing administrators and repeat
the procedure for newly promoted accounts. Update clients to send `totp`
as a string. See the [login contract](docs/API.md#administrator-login).

Migration `0005_scoped_access.sql` preserves platform roles. Existing
administrators continue to manage invitations. Creating applications,
managing teams and appointing administrators now require `super_admin`.
Provision a dedicated account using the bootstrap variables with a new,
operator-controlled email address and a fresh secret. Start one upgraded
instance, verify the role with `GET /api/v1/me`, then remove the bootstrap
settings. Reusing an existing email leaves its role and password intact.
Use a coordinated rollout because older binaries cannot parse the new role.
The Compose defaults are for local demonstrations only.

### Try invitation-only registration

1. Open the demo and keep the generated recipient email. Expand **Issue a code
   with the local demo administrator** and enter the local bootstrap password
   configured in Compose and a fresh six-digit authenticator code. Select
   **Sign in to issue an invitation**. Review the recipient, re-enter
   the administrator password and wait for the next TOTP. Select
   **Issue invitation** within two minutes. The demo fills in the invitation
   and attempts to sign out the administrator on success, failure, cancellation
   or timeout. You can also paste an existing code for its corresponding email.
2. Select **Run the whole flow**. The new account gets the `user` role. The
   next request repeats the invitation and should return `400 invalid_invitation`.
   Sign-in, refresh rotation and revocation follow. The transcript redacts
   credentials. Select **Reset** before trying another address.

**Client migration.** Migration `0004_invitations.sql` runs on startup. Existing
accounts need no data migration. Ensure at least one active administrator has
`users:write` before switching clients. Fresh installations outside Compose
need both bootstrap variables for initial access. The bootstrap operation
leaves any existing account at that address untouched.

Registration clients now need the `invitation_token` field. An administrator
obtains it once from `POST /api/v1/admin/invitations` and delivers it privately.
The 24-hour code is bound to the normalized address. Reissuing it invalidates
the previous code. Use the [invitation API](docs/API.md#invitation) to revoke
an unused invitation. PostgreSQL stores a digest and checks issuer authority
again when the recipient signs up.

Configuration is read from `AUTH_`-prefixed environment variables; every
variable, its default and what it does is listed in
[.env.example](.env.example).

## Testing

```bash
cd backend
cargo test
```

That runs everything that needs no infrastructure: unit tests over the security
primitives, and integration tests that build the real router, the real
middleware and the real services over in-memory adapters and drive them over
HTTP. The rejection paths are covered there — expired token, revoked token,
insufficient permission, reused refresh token, wrong password, deactivated
account, unknown permission name.

The integration tests in `backend/tests/adapters_postgres_redis.rs`,
`backend/tests/login_security.rs`, `backend/tests/incidents.rs`,
`backend/tests/oidc.rs`, `backend/tests/browser.rs` and
`backend/tests/scoped_access.rs`
use real services to check rotation, single-use TOTP under concurrency,
legacy session rejection, login budgets, PKCE redemption races, signing key
rotation, UserInfo, concurrent OAuth refresh and live delegated access.

```bash
docker compose up -d db redis
TEST_DATABASE_URL=postgres://auth:auth@localhost:5432/auth \
TEST_REDIS_URL=redis://localhost:6379 \
cargo test
```

Without those variables each adapter test prints a notice and returns. Setting
`REQUIRE_INTEGRATION_TESTS=1` turns a missing service into a failure instead, so
the suite cannot go green because nothing ran. Continuous integration sets it,
alongside `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`.

The opt-in Chromium tests require Python Playwright and a Chromium binary.
With the integration variables set, run `cargo test --locked --test browser
-- --include-ignored` from `backend/`. Set `CHROMIUM_PATH` to use a system
binary. The invitation test exercises the private demo and real TOTP windows
with disposable accounts. All browser fixtures listen only on loopback.

## Limitations

This is an architecture exercise, not an audited banking system. It has never
been penetration tested, has no third-party security review, and is not running
anywhere. Treat it as a demonstration of how these mechanisms fit together, and
do not put it in front of anything that matters.

Specifically:

- **First-party signing stays symmetric (HS256).** Keep that secret inside
  the service. Delegated tokens use RS256 with overlapping public keys.
  The private signing key and TOTP storage share a root of trust. Independent
  managed keys and an emergency withdrawal process remain pending.
- **Throttling covers login, consent starts, incident proofs and demo runs.** Registration, refresh, password changes
  and other routes still need budgets. The thresholds need load testing.
- **Audit coverage is partial.** Effective global grant edits through the API
  record the operator and both permission sets in the same transaction.
  Direct SQL changes need separate auditing. Export and independent tamper
  protection remain pending.
- **Global permissions require a current primary.** Every decision costs a
  database read even with a warm cache. A check already under way when a
  change commits can finish with its previous decision. Measure latency and
  test primary failover before relying on this boundary in production.
- **Email delivery and ownership verification are pending.** A code proves
  possession of an invitation. The issuer must verify the recipient separately.
  Self-service password reset, lost-device recovery, MFA key rotation,
  and MFA for additional roles remain pending. Password and TOTP login
  remains vulnerable to phishing even after a user registers a passkey.
  The provisioning operator can see the seed and must be trusted.
- **Load testing remains pending.** Local fault tests exercise revocation
  recovery. The ten-second containment target still needs validation across
  resource services, partitions and failover.
- **Private Compose uses a development database password.** Keep this stack
  on loopback. The separate portfolio deployment generates dedicated secrets.
- **The API flow demo at port 8080 keeps tokens in page memory.** Reserve it
  for isolated development. The account portal keeps tokens server-side.
  Each portal request adds database writes, and session keys currently
  share a root with administrator MFA. Scheduled cleanup is pending.

## License

MIT — see [LICENSE](LICENSE).
