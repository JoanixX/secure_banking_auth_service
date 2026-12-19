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

## Where session state lives

Postgres is the authority. Refresh-token families need transactions, a unique
index, and queries by family and by user; that is a relational workload and it
is stored relationally.

Redis holds only what is read on every authenticated request: the deny list of
withdrawn token ids, the per-user token version, and the role-to-permission
cache. All three are keyed lookups with a natural expiry, which is what Redis
is good at. The TTLs also do the garbage collection: a deny entry lives exactly
as long as the token it denies, so the store's size is bounded by traffic in the
access-token window and nothing has to sweep it. The equivalent table in
Postgres would need a scheduled cleanup job to avoid growing without limit.

Redis-backed revocation is part of the security state in the baseline. A
connection or query failure blocks authenticated requests and returns a
`500`. A reachable Redis instance with missing keys can return no deny entry
and version zero. PostgreSQL refresh-family records survive that loss, but
the baseline does not rebuild access-token revocation state from them. Durable
versions and explicit handling of unknown state are required for the proposed
containment target.

## A counter, not a timestamp

Retiring every token a user holds needs a single write that an unbounded number
of already-issued tokens will fail against. The obvious design is a "reject
anything issued before now" marker compared against the `iat` claim.

That was the first implementation, and the test suite rejected it. `iat` has
one-second resolution, so a token minted in the same wall-clock second as the
revocation lands on an ambiguous side of the boundary: a sign-in immediately
after a password change would sometimes produce a token the service refused.
Rounding the marker up made it fail closed instead of open, which is the right
direction but still wrong, and still intermittent.

The counter has no such boundary. Each user has a version; access tokens carry
the version they were minted under; revoking increments it. A token is either
from before the increment or after it, and nothing depends on how the two
events fall relative to a clock tick.

## Roles in the token, permissions outside it

The role travels in the access token, so an authorization decision needs no
database round trip to learn who the caller is. What that role may do is
resolved per request from the `role_permissions` table, through the Redis cache.

The split follows from how often each changes. A user's role changes rarely, and
when it does the service can afford to end their sessions — which it does,
precisely so a demotion is not delayed until the old token expires. A role's
permissions are operational configuration that an administrator may edit at any
time, and those edits should not require anyone to sign in again.

Storing permissions in the token instead would make both worse: the token grows
with every grant, and an edit would take up to fifteen minutes to take effect
with no way to hurry it.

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

- **Bounded permission propagation.** Instances use the same Redis keys when
  they share a cache. A role edit deletes its key, but a concurrent cache fill
  can repopulate it with stale data. A versioned design needs to prove freshness
  under concurrent edits, eviction and failover.
