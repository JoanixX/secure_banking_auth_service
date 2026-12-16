# Secure Banking Auth Service

A token-based identity service in Rust for a microservice estate, built on Axum
with PostgreSQL and Redis. It issues short-lived access tokens against rotating
refresh tokens, enforces per-endpoint permissions, and can withdraw a session
that has already been granted.

[![CI](https://github.com/JoanixX/secure_banking_auth_service/actions/workflows/ci.yml/badge.svg)](https://github.com/JoanixX/secure_banking_auth_service/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Security model

The runnable baseline is a Rust/Axum portfolio demo with PostgreSQL, Redis and
Docker. New accounts require an administrator invitation. Existing accounts
continue to sign in with their current credentials. The [identity design](docs/design/identity.md) specifies the target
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
| Password guessing and enrollment abuse | Argon2id, generic sign-in errors and one-time invitations. | Bound concurrent hashing, add layered rate limiting, verify addresses and require administrator MFA. |
| Refresh theft or replay | Hashed single-use refresh tokens, atomic rotation and family revocation. A concurrent duplicate can terminate the family. | Serialize refresh on the client, require reauthentication on ambiguous replay, and evaluate sender binding before permitting retry recovery. |
| Access theft and stale decisions | HS256 JWTs, 15-minute default expiry and Redis revocation checks. Missing Redis keys imply no deny entry and a version of zero. | Durable versions and fail-closed enforcement with a measured containment target under 10 seconds after a decision. |
| Cross-application or delegated privilege | Single JWT audience, platform roles and per-team delegation checked in PostgreSQL. | Asymmetric signing, client policies, OAuth authorization code with PKCE and object-level checks in resource services. |
| Incident handling and audit | Structured operational events and session revocation. | Durable audit, priority manager notification, authenticated quorum, account suspension and controlled recovery. |

The design work makes the intended controls and rollout gates reviewable.
Implementing those controls changes persisted state, client contracts and
administrative workflows and is deferred to later changes. The trade-offs are
explicit: online revocation reduces exposure and adds an availability
dependency, while strict refresh reuse handling contains ambiguous replay at
the cost of reauthentication after a lost response.

### A stolen refresh token is detected, not just tolerated

Refresh tokens are opaque 32-byte random strings, stored only as SHA-256
digests, and grouped into **families**. A sign-in opens a family; every refresh
consumes one token and issues its successor in the same family. Each token is
exchangeable exactly once.

That single-use rule is what turns theft into a detectable event. If an attacker
copies a refresh token, one of two things happens: they use it and the real
user's next refresh presents an already-consumed token, or the real user uses it
first and the attacker's attempt does. Either way the service sees one token
exchanged twice, which cannot happen in normal operation.

It cannot tell which party is the thief, so it does not try. The whole family is
revoked, the user's token version is incremented, and both sides have to sign in
again. The legitimate user loses one session; the attacker loses their foothold.
Other refresh families can still renew if the account remains active. Access
tokens from those sessions are also retired by the user-wide version bump.

The race is closed in the database rather than in Rust: rotation is a
conditional `UPDATE ... WHERE used_at IS NULL` inside a transaction, so two
simultaneous refreshes of the same token cannot both succeed. Exactly one wins
and the other is handled as a reuse.

### An access token can be withdrawn before it expires

A JWT is a signed statement about the past, and its holder cannot be made to
forget it. That is the well-known cost of stateless tokens, and it is why every
token this service mints carries two extra claims.

`jti` is a unique token id. Denying one specific token — a sign-out — writes
`revoked:jti:<id>` to Redis with a TTL equal to the token's remaining life, so
the entry disappears exactly when it stops meaning anything and the deny list
cannot grow without bound.

`ver` is the user's token version at issuance. Redis holds the current version
per user, and any token carrying a lower one is refused. This is the lever that
retires an unbounded number of live tokens with a single increment, and it is
pulled by every event that should end a user's access at once:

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
The service resolves the role's permissions through Redis and PostgreSQL.
Application access uses the authenticated subject and live PostgreSQL data.

### Delegate five of seventeen accounts

A `super_admin` creates an application and team, enrolls a manager and 17
members, then assigns five member IDs to that manager. The manager's roster
contains five entries. The manager can set `viewer`, `approver` or `none` for
those five. Attempts to edit the other twelve receive 403. Withdrawing an
assignment removes its grant, even for an already issued access token.

The [API contract](docs/API.md#application-and-team-access) lists all nine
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

### Tokens are only accepted by the service they were addressed to

Verification requires `iss` and `aud` rather than using
`Validation::default()`, which checks only signature and expiry. Without that, a
token minted by any peer service sharing the HMAC secret would be accepted here.

### Failing closed

- The process refuses to start on a JWT secret shorter than 32 characters.
- It pings Redis before binding a listener. Revocation is checked on every
  authenticated request, so a service that started without Redis would be one
  that silently accepts revoked tokens.
- A Redis lookup failure surfaces as a `500`, never as "nothing is revoked".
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
cp .env.example .env    # optional; the compose file has working defaults
docker compose up --build
```

That brings up Postgres, Redis, the service and a small browser demo. Migrations
apply on startup, and a super administrator is created from
`AUTH_BOOTSTRAP_ADMIN_EMAIL` and `AUTH_BOOTSTRAP_ADMIN_PASSWORD` if the address
is not already registered.

- API: `http://localhost:3000`, routes under `/api/v1`
- Health: `http://localhost:3000/health`
- Browser demo: `http://localhost:8080`

### Upgrade existing deployments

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
   configured in Compose. Select **Issue invitation**. The demo fills in the
   code and signs out the administrator. You can also paste an existing code
   for its corresponding email.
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

The adapter and scoped authorization tests in `backend/tests/adapters_postgres_redis.rs`
and `backend/tests/scoped_access.rs` need real services, and cover what in-memory doubles cannot vouch for: that the SQL is
correct, that the conditional `UPDATE` really does make rotation single-use, and
that Redis expiry behaves as assumed.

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

## Limitations

This is an architecture exercise, not an audited banking system. It has never
been penetration tested, has no third-party security review, and is not running
anywhere. Treat it as a demonstration of how these mechanisms fit together, and
do not put it in front of anything that matters.

Specifically:

- **Signing is symmetric (HS256).** Every service holding the secret can mint
  tokens as well as verify them. An asymmetric scheme is what you would need
  before distributing verification past a trust boundary, and it is not built.
- **There is no rate limiting.** Argon2id makes each sign-in guess expensive,
  which is not the same as bounding how many can be attempted.
- **There is no audit log.** Revocations, role changes and reuse detections are
  written to the structured log with the user id attached, but there is no
  queryable, tamper-evident record of who did what.
- **Permission decisions depend on Redis cache freshness.** The adapter uses
  shared Redis keys and deletes the role key on edits. A concurrent stale read
  can repopulate the key, so invalidation alone does not establish a propagation
  bound.
- **Email delivery and ownership verification are pending.** A code proves
  possession of an invitation. The issuer must verify the recipient separately.
  Password reset and multi-factor authentication also remain pending.
- **Nothing here has been load tested.** No throughput or latency figure is
  claimed anywhere in this repository, because none has been measured.
- **The compose file ships development credentials in plaintext.** They are
  placeholders and are unsafe anywhere but a local machine.
- **The browser demo is a demonstration, not a reference client.** It keeps
  tokens in memory in a single page and makes no attempt at the storage and
  XSS-hardening a real front end would need.

## License

MIT — see [LICENSE](LICENSE).
