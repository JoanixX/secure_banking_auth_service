# Architecture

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

## Two token types

Access tokens are stateless JWTs with a fifteen-minute lifetime. Refresh tokens
are opaque 32-byte random strings whose authoritative record lives in Postgres.

The split exists because the two properties cannot be had in one token. A
stateless token is cheap to verify — a signature check, no round trip — but
cannot be withdrawn, because its holder cannot be made to forget it. A stateful
token can be withdrawn at any moment but costs a lookup on every use. Running
both puts the cheap check on the hot path and the revocable credential on the
path that runs once every fifteen minutes.

The alternative — one long-lived JWT — is what makes a leak unrecoverable: there
is no lookup at which to say no.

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

Losing Redis loses no durable state — the worst case is a cache miss and a
database read — but it does mean revocation cannot be checked, so the service
refuses to start until Redis answers, and a lookup failure surfaces as a `500`
rather than as "nothing is revoked".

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

## What was considered and not built

- **Asymmetric signing (RS256/EdDSA).** HS256 means every service that can
  verify a token can also mint one. An asymmetric scheme would let peers verify
  without being able to issue, and is the right answer before verification is
  distributed past a trust boundary. It is not built here, and the limitation is
  stated in the README rather than papered over.
- **Rate limiting on sign-in.** Argon2id makes each guess expensive, but
  expensive is not the same as bounded. This belongs in front of the service or
  in a middleware layer and is currently absent.
- **A permission cache invalidation channel.** The cache is invalidated by the
  instance that performs the edit. Several instances behind a load balancer
  would each keep their own copy for up to the TTL. A pub/sub invalidation would
  close that, and is not built.
