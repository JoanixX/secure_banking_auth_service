# Architecture

This page describes the runnable baseline. See the [identity design](design/identity.md)
and [incident design](design/incidents.md) for proposed capabilities.

## Ports and adapters

The crate is arranged so that dependencies point inward. `domain` holds
entities and has no dependencies of its own. `core` holds the security rules
and the traits they need — `UserRepository`, `RefreshTokenRepository`,
`RevocationStore`, `PermissionResolver` — and names neither Postgres nor Redis.
`infra` implements those traits. `api` translates HTTP into core calls and core
errors into status codes. `lib.rs` is the composition root: the only place that
knows which adapter satisfies which port.

The layout costs something. There is a trait and an adapter where a direct call
would do, and reading one request path means opening four files instead of one.
It buys one concrete thing, which is worth naming because it is the reason the
structure survived rather than a principle applied for its own sake:

**The security rules are tested without infrastructure.** `backend/tests/` builds
the real router, the real middleware and the real services over in-memory
adapters, and drives them over HTTP. Reuse detection, permission enforcement and
revocation are all covered on a plain `cargo test`, with no database to stand up
and no sleeps. A second file, `adapters_postgres_redis.rs`, covers what the
doubles cannot vouch for — that the SQL is correct and that Redis expiry behaves
as assumed — and runs against real services in continuous integration.

## First-party token types

First-party access tokens are JWTs with a fifteen-minute default lifetime. Refresh tokens
are opaque 32-byte random strings whose authoritative record lives in Postgres.

A JWT can be verified locally against its signature and claims. The middleware
also checks Redis for revocation on each authenticated request. Refresh tokens
are exchanged against PostgreSQL instead of being sent to resource endpoints.
The two credentials therefore have separate lifetimes, exposure and
revocation mechanisms.

## Durable revocation

Suppose a user changes a password and the server stops before Redis sees
the withdrawal. The next protected request still reads `users.token_version`
from the PostgreSQL primary. The signed `rev` must match exactly. This also
works when two tokens are issued in the same second, when `iat` cannot
order them. A stale or future revision fails even if Redis is empty.

### Write and read paths

1. Global logout, administrator withdrawal, password changes, role changes
   and deactivation lock the user before retiring refresh families. The
   same transaction advances the revision, records `revision.<reason>` with
   the subject and new version in `security_audit`, and inserts one
   `revocation_outbox` row keyed by subject and version. The revision moves
   even when the account has no refresh rows. A failed insert rolls back
   the transaction. Passkey withdrawal includes its unique operator receipt.
2. First-party refresh reuse closes the affected chain and advances the
   revision only when it changes a row. The revision also retires browser
   pairs and delegated grants at the next online check. Other standalone
   first-party refresh credentials can still rotate. Rotation prepares a
   token with the observed revision before consuming the credential, so a
   racing replay cannot give the winner a newer revision.
3. The bearer middleware uses the existing account lookup for role,
   status, incident epoch and revision. Browser creation and renewal check
   the revision under a shared account lock. OAuth checks it at approval,
   exchange and online use, and under lock when starting or renewing a
   delegated family. The independent `security_epoch` controls incident
   suspension and recovery. An ordinary logout does not retire passkeys.
4. Redis mirrors positive revisions at `rev:user:<uuid>` for 24 hours.
   A Lua comparison accepts only forward updates. Equality leaves the
   expiry unchanged. SQL bounds revisions at 2^53 − 1 for exact comparison.
   A current login or online check repairs a missing or lower mirror. A
   higher mirror denies the request. A Redis error blocks protected use.
   The service still needs a live OAuth session marker and checks the
   individual first-party bearer deny list.

### Account revision delivery and operations

The caller tries delivery for up to 900 ms after commit. Each Tokio worker
polls every 250 ms when idle and drains available work immediately. Both
paths use `FOR UPDATE SKIP LOCKED` and a three-second lease. They release
the database lock before contacting Redis. A publication has a 500 ms
timeout. The attempt number prevents an expired worker from acknowledging
or delaying a newer lease. A Redis failure schedules another attempt after
1, 2, 4, 8, 16 or 32 seconds plus up to one second of jitter. Retries continue
at the cap. Crashes leave the row eligible after lease expiry.

Delivery is at least once. A crash after the Redis write may repeat that
write. An older event cannot decrement a newer cached value. Success deletes
only the claimed work item. The append-only audit remains. No credential
material goes into the queue. Incident notifications use a separate queue.

Watch `pending` and `oldest_ms` every 30 seconds, `attempts` on retries and
`propagation_ms` from enqueue to acknowledgement. Investigate growing depth
or age by checking worker health and Redis connectivity. Leave pending work
intact. If Redis is ahead of PostgreSQL after a restore, isolate traffic and
reconcile the authoritative history before reopening access.

Queue lag measures cache convergence. The containment target is denial at
every sensitive resource within ten seconds of an accepted decision. Local
tests cover failed delivery, duplicate workers, replay, rollback and eviction.
They do not establish an end-to-end latency bound. Already authorized work
can finish. External services that verify only signatures miss revocation.
Permission cache freshness is a separate concern.

### Individual logout

A customer signs out on a shared workstation and keeps a phone signed in.
The workstation sends its bearer and refresh credential to
[the logout endpoint](API.md#individual-logout). The phone's independent
family and access token keep working. The account revision stays unchanged.

1. Axum verifies the first-party JWT before accepting its subject, UUID
   `jti` and exclusive `exp`. A known Redis denial ends the request early.
   On a miss, the existing account query uses an indexed `NOT EXISTS`
   against `revoked_access_tokens` on the primary. This adds an index
   lookup without another network round trip. Browser resumption also
   checks the durable denial before renewing a sealed pair.
2. SQLx writes only the UUID and expiry to the temporary deny list. A
   unique insert gates the append-only `access.logout` event with subject
   and actor IDs. A duplicate cannot add another event or close a different
   family. The audit omits the bearer, refresh digest and token ID.
3. When the request includes a refresh credential, the transaction locks
   the account before looking up the digest. Rotation takes a shared lock
   on the same account. If rotation commits first, withdrawal includes its
   successor. If withdrawal commits first, rotation cannot consume a revoked
   row. Both the lookup and update restrict the family to the caller. Any
   write failure rolls back the entire decision.
4. After commit, the service spends up to 500 ms caching a positive denial
   under `revoked:jti:<uuid>` with `SET EXAT` at the signed expiration.
   A failed cache write logs a warning. Individual denials need no delivery
   queue because every miss already checks PostgreSQL. Redis availability
   remains mandatory during request authentication. A dependency error
   cannot turn a failed check into an authorization.
5. Each replica runs a Tokio cleanup task. It removes up to 500 rows per
   transaction with `FOR UPDATE SKIP LOCKED` using the expiry index. Full
   batches repeat after 250 ms. Smaller batches and failures wait 30 seconds.
   The database retains denials for at least one minute beyond expiry to
   absorb small clock differences. Keep service and database clocks in sync.
   Delayed cleanup uses space without extending a JWT's lifetime.

The guarantee starts at commit for subsequent online checks. An authorized
request can finish. Closing a refresh family does not retract other bearers
already minted from it. Use global withdrawal when the affected token set is
unknown. OAuth and service credentials keep their separate revocation flows.

### Upgrade through migration 0017

Drain every old writer and verifier before applying the migration. Back up
the database and plan for the lock and audit volume of retiring old browser
and renewable OAuth sessions. Mixed versions are unsafe. A legacy Redis
counter cannot establish the initial trusted value. Existing users start at
one and newly created users at zero. First-party JWTs require `rev`. Legacy
delegated grants lack that field and decode at zero, which cannot match an
upgraded account. Legacy `ver:user:` keys expire independently.

Restart all instances together. Browser users sign in again and OAuth clients
repeat authorization. A valid standalone first-party refresh token can
rotate. Confirm a pre-upgrade bearer fails and a new one succeeds. Keep
the migration and audit history after cutover. Reverting the source cannot
restore retired credentials. For recovery, drain traffic and roll forward
with a compatible verifier. Restoring an older snapshot can revive credentials.

### Upgrade through migration 0018

After 0017, drain old writers and verifiers, apply `0018_individual_logout.sql`
and restart all instances with the new checks. The migration adds an empty
table and an expiry index. It preserves existing users, account revisions,
refresh families and outbox rows. Previously issued first-party JWTs already
carry UUID strings. Their JSON format stays the same.

Pre-upgrade individual denials exist only in Redis. Preserve those keys
until the last legacy access token expires. For a cutover without reliance
on that cache, stop legacy issuance and wait the longest previously issued
access lifetime plus clock skew before reopening protected traffic. If cache
history is uncertain, use the drained cutover. Older binaries ignore durable
denials. Keep the table and audit, isolate traffic and roll forward with a
compatible verifier if recovery is needed.

## Roles in the token, permissions outside it

Authentication compares the JWT role with the current account. A change to
an individual's role ends their sessions. Changing a global role's permission
set affects everyone with that role while keeping their sessions intact.
Application and team grants continue to use their own live queries.

### Reading a global policy

1. Read the role's UUID from `role_policy_versions` on the PostgreSQL primary.
   A missing row or failed query stops authorization, even with a warm cache.
2. Look up `perms:v2:{role}:{version}`. Verify the HMAC-SHA256 tag before
   decoding the payload, then compare the embedded role and UUID with the
   requested pair. This prevents replaying a genuine entry under another key.
   The adapter derives a separate key from the configured MFA root with the
   label `rbac/permission-cache/v1`. Root compromise affects both uses.
3. On a miss, eviction, invalid record or Redis error, read the UUID and grants
   together in one SQL statement. An edit during the lookup can change the
   UUID. Fill only the key selected by that statement, including for an empty
   set. A failed fill leaves the SQL decision intact. Each cache read or fill
   has a 200 ms budget. Session revocation checks still require Redis.

A reader that saw version A may finish writing its cache entry after another
instance commits B. Checks that start after that commit see B or a later
version, so they cannot use A. This requires a current primary and upgraded
readers. A check overlapping the commit may finish with A. An already
authorized operation can complete. Sensitive writers that need a stronger
boundary must recheck authority inside their transaction.

`AUTH_PERMISSION_CACHE_SECONDS` controls retention (default 300, zero skips
the permission cache). A hit still costs one database query and a cache
lookup. A miss adds a second query and a best-effort fill. With seven grants
per role, benchmark against reading the set directly before scaling out.

### Editing and auditing

The API checks fresh proof and the target role restrictions. The repository
locks the editor account for a shared read, locks the editor and target role
rows in stable order and rechecks `roles:write`. Empty roles have lockable
rows. With these locks held, the repository compares the target version
with the operator's `expected_version` before checking for a no-op or
changing grants. A mismatch returns `409 policy_conflict` with no grant
change, cache write or success audit from the replacement.

The directory reads every built-in role's version and complete permission
set in a single SQL statement. A missing version or unrecognized grant
stops the directory response to keep an incomplete form from silently
removing privileges. Each UUID belongs to one revision of one role. If a
policy changes from A to B and back to A, the original form is still stale.
Editing another role leaves the target's version valid.

This combines optimistic concurrency across the human review interval with
a short database lock during the write. No transaction stays open while
the user edits. The version detects lost updates. Authorization and fresh
proof are separate checks. A client that refreshes only the UUID before
saving defeats the purpose of review.

The transaction compares sorted, distinct grants, changes only the differences
and records the operator, role, time, versions and both sets in
`role_policy_audit`. An audit failure rolls back the edit. Equal sets leave
the version and audit unchanged. A trigger rejects updates, deletes and
truncation of audit records. Protect database ownership separately.

Migration `0019` assigns a UUID to each role, including empty built-in roles.
Triggers rotate versions on grant inserts, deletes, updates (both roles on a
move) and truncation. Only the final committed value becomes visible. Direct
SQL changes rotate versions but bypass API checks and actor attribution.
Restrict writes to policy tables and keep the triggers enabled.

### Upgrade and recovery

Pause policy writes while upgrading the API and its clients. All writers
must enforce the version check. An older server can still accept a blind
replacement. Reopen forms after upgrading and keep edits paused if rolling
back to an incompatible server.

Drain legacy readers and writers before enabling edits. Apply `0019` after
`0018` and start all instances against the same primary. Old unversioned
entries expire naturally. Keep the migration and audit history during
recovery. Route traffic only to compatible builds, since legacy readers can
reuse stale grants. After restoring a backup, reconcile any lost changes and
rotate versions before resuming authorization.

## Delegated authorization

The [OAuth and OpenID Connect flow](oidc.md) uses separate routes and a
dedicated provider adapter. PostgreSQL owns application registration, live
permissions and the encrypted signing key. Redis owns short-lived browser
transactions, single-use codes and active delegated sessions. Only the
issuer receives credentials. Both login flows use the same account and
source limits, Argon2id worker pool and privileged TOTP policy.

Clients verify RS256 ID tokens with published keys. Online access checks
also require the correct token type, application audience, current grants
and session state. The private HS256 secret stays inside the identity service.

## Remaining work

- Measure global authorization latency with and without Redis snapshots.
  Exercise primary failover under load and verify that promotion preserves
  acknowledged policy changes before reopening traffic.
