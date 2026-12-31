# Implementation scaffolding

## Existing file responsibilities

The Rust crate separates the domain, use cases, adapters and HTTP routes.

| File under `backend/` | Responsibility and boundary |
| --- | --- |
| `src/domain/access.rs` | Application roles, supported actions and team boundaries. |
| `src/core/ports/access.rs` | Defines the scoped read and write contracts, including atomic changes to a list of user IDs. |
| `src/core/services/access_service.rs` | Validates target counts, uniqueness and delegation rules and resolves effective permissions. |
| `src/infra/repo/access_repo.rs` | Locks the team, sets the transaction-local audit actor and rejects partial grants. |
| `src/api/routes/access.rs` | Requires fresh credentials on membership, assignment and grant writes, including both batch endpoints. |
| `src/domain/invitation.rs` | Issuer, normalized address, credential digest and expiration. Keeps raw codes out of persistence. |
| `src/domain/user.rs` | Identity, email normalization and global role. Excludes password hashes from serialized users. |
| `src/domain/permission.rs` | Defines permission identifiers and binds each reviewed role policy to its version and complete grant set. |
| `src/domain/session.rs` | Refresh credential records, validity and revocation reasons. Keeps lifecycle state independent of HTTP and Redis. |
| `src/core/ports/mod.rs` | Repository, revocation and permission contracts. Allows rules to run against in-memory adapters. |
| `src/core/services/auth_service.rs` | Registration, login, rotation and logout orchestration. Keeps credential policy out of handlers. |
| `src/core/services/admin_service.rs` | Administrative operations and their domain invariants. Keeps role mutations away from transport details. |
| `src/infra/security/login.rs` | Enforces atomic Redis login budgets and emits pseudonymous threshold events. |
| `src/infra/security/totp.rs` | Provisions encrypted seeds, verifies time steps and rejects replay across replicas. |
| `src/infra/security/hashing.rs` | Argon2id password operations. Isolates password-hashing parameters and error handling. |
| `src/infra/security/token.rs` | JWT issuance and verification, plus refresh-token hashing. Centralizes cryptographic choices and claim validation. |
| `src/infra/repo/user_repo.rs` | Checks durable bearer denials with the account lookup, checks issuer authority and records redemption with account creation. |
| `src/infra/repo/refresh_token_repo.rs` | Rotates refresh tokens, commits individual logout and global withdrawals, and prunes expired bearer denials. |
| `src/infra/repo/permission_repo.rs` | Reads policy snapshots, checks the reviewed version under lock and commits replacements with their audit records. |
| `src/infra/repo/permission_repo/cache.rs` | Authenticates Redis snapshots and binds each entry to its role and version. |
| `migrations/0019_role_policy_versions.sql` | Seeds per-role versions, rotates them on grant changes and protects the policy audit. |
| `tests/policy_versions.rs` | Exercises delayed fills, stale edits, competing writers, proof replay, SQL changes and audit rollback in isolated schemas. |
| `src/infra/cache/revocation.rs` | Caches committed bearer denials until JWT expiry and mirrors account revisions monotonically. |
| `src/infra/cache/revocation/outbox.rs` | Claims due revisions, fences acknowledgements by attempt, backs off failures and reports delivery lag. |
| `migrations/0017_durable_revocations.sql` | Separates legacy and durable revisions, retires legacy browser and delegated sessions and creates the pending delivery queue. |
| `tests/durable_revocations.rs` | Exercises account withdrawal during a cache failure, parallel worker recovery and eviction after acknowledgement. |
| `migrations/0018_individual_logout.sql` | Stores denied first-party token IDs with an expiry index for bounded cleanup. |
| `tests/individual_logout.rs` | Exercises cross-instance denial, cache loss, browser renewal, ownership, rollback, cleanup and racing rotation. |
| `src/infra/db/mod.rs` | Database pool and migration startup. |
| `src/api/dtos/auth.rs` | Credential input validation and explicit auth responses. |
| `src/api/dtos/admin.rs` | Requires a reviewed UUID on permission replacements and returns a version for each role. |
| `src/api/extract.rs` | Extracts authenticated callers, validates payloads and checks fresh operator proof on sensitive requests. |
| `src/api/middleware/auth.rs` | Authenticates the request and checks revocation. |
| `src/api/middleware/rbac.rs` | Enforces the route's required permission. |
| `src/api/routes/auth.rs` | Handles invitation proof, public redemption, credentials and session lifecycle. |
| `src/api/routes/admin.rs` | Uses shared operator verification before dispatching sensitive writes to the administrative service. |
| `src/api/routes/mod.rs` | Defines the public/protected route split and CORS policy. |
| `src/config/mod.rs` | Validates deployment configuration. |
| `src/utils/telemetry.rs` | Structured operational logging. |
| `src/lib.rs` | Connects ports to concrete adapters and bootstraps the demo administrator. |
| `src/main.rs` | Runs private operator enrollment or starts the API with migrations and socket peer metadata. |
| `migrations/0001_users.sql` | Users, password hashes and global role storage. |
| `migrations/0002_refresh_tokens.sql` | Refresh families, token digests and lifecycle state. |
| `migrations/0003_role_permissions.sql` | Role-permission mappings and initial grants. |
| `migrations/0004_invitations.sql` | Current invitation per address with cancellation and consumption state. |
| `migrations/0005_scoped_access.sql` | Super administrator grants, applications, teams and cascading assignment removal. |
| `migrations/0016_delegation_audit.sql` | Records invitation lifecycle changes and team mutations, including cascading withdrawals, without secrets. |
| `tests/scoped_access.rs` | Checks the five-of-seventeen delegation, batch rollback, real operator proof and concurrent withdrawal. |
| `tests/invitations.rs` | Checks issuer restrictions, rejected credentials and single-use enrollment. |
| `tests/browser/invitations.py` | Exercises the private demo dialog, cancellation, replay denial, administrator logout and redemption in Chromium. |
| `migrations/0006_admin_mfa.sql` | Stores encrypted factors and records second-factor proof on refresh chains. |
| `tests/login_security.rs` | Verifies enrollment, replay, rotation, login budgets and dependency failures. |
| `src/domain/incident.rs` | Case summary, decision vocabulary and strict threshold. |
| `src/core/ports/incidents.rs` | Incident reporting, review and recovery contract. |
| `src/infra/repo/incident_repo.rs` | Locks cases and memberships, checks authority and commits recovery or suspension with audit evidence. |
| `src/infra/incident_worker.rs` | Advances deadlines and delivers leased outbox items to Mailpit. |
| `src/api/routes/incidents.rs` | Requires fresh credentials and handles no-store recovery responses. |
| `src/showcase.rs` | Limits the public runner to fixed scripts and removes synthetic accounts. |
| `migrations/0007_incidents.sql` | Adds incident state, durable epochs, electorate, audit triggers and outbox. |
| `migrations/0008_incident_notifications.sql` | Queues notices and opens scoped review on family replay. |
| `tests/incidents.rs` | Checks voting, recovery, manager review, cross-instance denial and runner isolation. |
| `src/domain/oidc.rs` | Validates callbacks, scopes and PKCE values and defines grant and access claims. |
| `migrations/0009_oidc.sql` | Persists client policy and enforces one active signing key. |
| `src/infra/oidc/keys.rs` | Provisions, wraps and rotates keys, publishes JWKS, signs tokens and verifies access signatures. |
| `src/infra/oidc/mod.rs` | Stores registrations and atomically consumes transient grants across replicas. |
| `src/api/routes/oidc/admin.rs` | Restricts client registration, disablement and signing key rotation to super administrators. |
| `src/api/routes/oidc/consent.html` | Presents the callback, requested permissions and issuer-hosted credential form. |
| `src/api/routes/oidc/authorization.rs` | Binds browser consent to a pending request and issues the callback code. |
| `src/api/routes/oidc/token.rs` | Authenticates clients, exchanges codes and enforces bearer type and audience on resources. |
| `src/api/routes/oidc/mod.rs` | Publishes metadata and checks active identity, revocation and scope eligibility. |
| `migrations/0010_oauth_refresh.sql` | Enforces one current refresh digest per delegated family and records revocations and scoped review requests. |
| `src/infra/oidc/refresh.rs` | Locks families, rotates refresh credentials, applies expiry bounds and persists revocation. |
| `tests/oidc/refresh.rs` | Verifies consent, rotation races, client isolation, outages, deadlines and withdrawal. |
| `tests/oidc.rs` | Exercises browser transactions, replay, issuer and audience boundaries, rotation and outages. |

## Service identities

| File under `backend/` | Responsibility |
| --- | --- |
| `migrations/0011_service_clients.sql` | Creates separate service registrations and an append-only credential and bearer history. |
| `src/domain/service_client.rs` | Defines the machine subject namespace, audience, scope ceiling and JWT profile. |
| `src/infra/oidc/services.rs` | Checks secrets, records lifecycle changes and issuance, enforces shared budgets and reads application aggregates. |
| `src/api/routes/oidc/services.rs` | Authenticates machine clients and checks bearer authority for each report. |
| `tests/oidc/services.rs` | Verifies client separation, rotation races, cross-application denial, revocation, outages and throttling. |

## First-party browser sessions

| File under `backend/` | Responsibility and boundary |
| --- | --- |
| `migrations/0012_browser_sessions.sql` | Stores sealed pairs by handle digest and removes them on family revocation. |
| `src/infra/repo/browser.rs` | Derives keys, checks live credentials and serializes renewals and device withdrawal in PostgreSQL. |
| `src/api/routes/browser/mod.rs` | Restricts browser requests by origin and CSRF, injects internal bearer credentials and binds the portal routes. |
| `src/api/routes/browser/account.html` | Defines sign-in, device management, the user directory and confirmation dialog. |
| `src/api/routes/browser/style.css` | Provides responsive layouts and focus indicators without external resources. |
| `src/api/routes/browser/app.js` | Keeps CSRF state in memory, renders text safely and submits explicit user actions. |
| `tests/browser.rs` | Checks two instances against shared storage, including CSRF, renewal, authorization and revocation. |

## WebAuthn registration and sign-in

| File under `backend/` | Responsibility and boundary |
| --- | --- |
| `migrations/0013_passkeys.sql` | Uniqueness, enrollment and withdrawal audit, and automatic retirement on security epoch changes. |
| `migrations/0014_passkey_sign_ins.sql` | Records one receipt per accepted challenge and revokes linked refresh families when a key is retired. |
| `migrations/0015_revocation_step_up.sql` | Prevents duplicate withdrawal receipts in the append-only security audit. |
| `src/infra/passkeys/mod.rs` | Binds WebAuthn to the issuer host, stores temporary state in Redis and verifies registration with the library. |
| `src/infra/passkeys/login.rs` | Separates login and revocation challenges, enforces shared limits and verifies discoverable assertions. |
| `src/infra/passkeys/step_up.rs` | Locks the operator, target, session and grant, then commits credential state, audit evidence and withdrawal together. |
| `src/infra/passkeys/repository.rs` | Rechecks the owner and session under lock, serializes changes and limits the fields returned to the browser. |
| `src/api/routes/browser/passkeys.rs` | Guards credential changes and handles the two requests for administrative session withdrawal. |
| `src/api/routes/browser/passwordless.rs` | Binds the two login requests with a temporary cookie and routes verified assertions through account and MFA policy. |
| `tests/browser/passwordless.rs` | Checks challenge privacy, browser binding, expiry, dependency failures and shared limits across replicas. |
| `tests/browser/passkeys.rs` | Exercises session binding, MFA, concurrency, incident withdrawal and the opt-in loopback browser fixture. |
| `tests/browser/passkeys.py` | Drives Chromium with a virtual CTAP2 authenticator to check sign-in, replay, administrator TOTP and both credential and session withdrawal. |

## Proposed files and contracts

The design files in this directory are the scaffolding for future changes.
These paths describe possible extensions to enrollment, audit and revocation.

| Proposed file under `backend/` | Responsibility and first acceptance check |
| --- | --- |
| `src/core/services/enrollment_service.rs` | Invitation issuance and redemption within the caller's grant ceiling. Concurrent redemption succeeds once. |
| `src/infra/repo/invitation_repo.rs` | Atomic redemption with membership persistence. Test rollback after a failed grant. |
| `src/infra/repo/audit_repo.rs` | Append audit events and enqueue notifications transactionally. Record denial outcomes without logging credential material. |
| `src/infra/notifications/email.rs` | Deliver approved templates from outbox entries. Retrying an event must not duplicate the intended notification. |
| `src/infra/cache/rate_limit.rs` | Extend login budgets to other routes and client identities. Test overlap, concurrency and unavailable Redis. |
| `src/api/routes/enrollment.rs` | Expose invitation operations through authenticated admin routes and a limited redemption endpoint. |
| `migrations/NNNN_invitation_memberships.sql` | Add invitation memberships. Require a compatibility and backfill review. |

Add durable schema and repository contracts before wiring callers. Backfill
versions and bound freshness before distributing verification or activating
sensitive routes. Enroll existing accounts explicitly before delegating access. Enable new authorization and incident
routes only after their corresponding end-to-end and failure-mode checks pass.
