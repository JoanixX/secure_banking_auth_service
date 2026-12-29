# Identity and access design

## Baseline

The Rust/Axum demo requires an invitation for registration. Login requires a
password plus an operator-provisioned TOTP for `admin` and `super_admin`.
Other accounts use passwords. Redis limits attempts per normalized account
and socket peer. See the [login contract](../API.md#administrator-login).

The first-party service issues HS256 access tokens for one configured audience, rotates opaque refresh tokens
in PostgreSQL and checks endpoint permissions against globally assigned roles.
PostgreSQL owns the [account revision](../architecture.md#durable-revocation)
and [individual bearer denials](../architecture.md#individual-logout).
Redis mirrors both and caches permissions.
The default first-party access-token lifetime is 15 minutes. The
[delegated profile](../oidc.md) uses a client registry, S256 PKCE, five-minute
RS256 access tokens and optional OpenID Connect sign-in. Application and team grants
are checked directly in PostgreSQL. See the [API](../API.md#application-and-team-access)
for the implemented delegation contract.

Active administrators with `users:write` issue address-bound invitations for
ordinary accounts. The API returns the code once for manual delivery. PostgreSQL
stores the digest, checks current issuer authority, and consumes the invitation
in the account creation transaction. The remaining design extends this to
verified delivery and membership assignment during enrollment.

The target keeps Rust, PostgreSQL, Redis, Docker, JWT access tokens and Argon2id.
PostgreSQL owns identity, client and authorization state. Redis accelerates
revocation, effective-permission checks and rate limits. Axum handles transport
validation and errors. The core owns security decisions, and resource services
enforce access at the requested object.

## Current delegation boundary

A newly bootstrapped `super_admin` manages applications, teams and assignments.
The global `admin` role continues to manage invitations. Both roles are
separate from a team manager, who has the global `user` role. The manager
may set an application role for assigned members only. Each team write
locks the team row before inspecting assignments. A replacement keeps
existing grants for the intersection of both lists. The database cascades
removals to grants, so an old JWT cannot recreate a withdrawn assignment.

Global RBAC still applies independently to platform endpoints. Granting
directory access to the global `user` role also grants directory access to
every team manager and member. Keep that role limited to `profile:read`
when directory visibility must follow team assignments.

## Target enrollment and delegation

Provision the first super administrator through an audited deployment operation.
Existing super administrators invite subsequent administrators. An authorized
administrator invites ordinary users within their assignment. Invite redemption
creates the account or attaches membership to an already authenticated account.
Each invitation is bound to a verified address, application or team, permitted
initial grants and a short expiration. Store only the digest of the random
invitation credential. Consume it once in the same transaction that grants
membership. Require MFA for administrators and step-up authentication for
invites, policy changes, account recovery and sensitive grants. An email link
confirms control of an address and does not, by itself, restore privileged access.

Model platform roles, application roles, team membership, and explicit delegated
subject assignments separately. A finance manager can administer five of a
team's 17 accounts only if five active assignments grant that authority in the
finance application. Check the actor, target, application, requested permission
and role ceiling on every operation. Invitations and grant edits cannot enlarge
the caller's own authority, operate on a higher-privilege account or remove the
last usable super administrator. Inherit platform permissions only where the
policy explicitly grants them.

For example, releasing a payment batch requires a token with the finance API
audience and `payments:approve` scope, an active approver grant for the batch's
team and a different approver from the batch creator. A scope limits the
delegated token, a role supplies candidate permissions, and object and team
rules decide whether that permission applies. Payments are an illustrative
downstream operation.

## Clients and token lifecycle

The [current contract](../oidc.md) covers interactive grants, consented
offline access and refresh revocation. [Service identities](../service-clients.md)
use independent registrations with application-specific report audiences.
The [account portal](../browser-sessions.md) uses a same-origin backend
for first-party sessions. Its cookie does not authorize delegated requests.
Sender binding remains a design target.

1. Register every application with a client ID, allowed redirect URIs, grant
   types, resource audiences and scope ceiling. Use authorization code with
   PKCE (S256) for user delegation. Bind the code to the client, exact redirect
   URI and verifier challenge. Use one-time codes and validate client state at
   the redirect. A confidential client authenticates at the token endpoint.
2. Run credential entry on the identity service. Bound request size and Argon2id
   worker concurrency. Rate-limit by normalized account, source and client,
   with a global budget and generic responses. Respect trusted proxy boundaries
   for source addresses. Never enable the OAuth password grant.
3. Issue an audience-bound JWT signed by a managed asymmetric key. Publish
   verification keys through JWKS with overlap for planned rotations. Validate
   algorithm, issuer, audience, expiry and token type. Carry subject, client,
   session, identifier, scopes and revocation versions. Reject credentials
   issued for other uses. Keep passwords, signing keys and tokens out of logs.
   Back browser clients with a confidential server that stores refresh tokens
   and uses a Secure, HttpOnly session cookie with CSRF protection.
4. Use client credentials for service identities when needed, with independent
   scope and audience registration and no user refresh token. OAuth describes
   delegated authorization. The `openid` scope enables user identity in the interactive flow.
5. Store a digest of each opaque refresh token in PostgreSQL. Bind it to the
   client and session family and apply idle and absolute expiry. Consume the
   presented row and insert one successor atomically. Coordinate refreshes at
   the client and avoid automatic replay after an ambiguous response. An
   indistinguishable duplicate revokes the family and requires sign-in again.
   Consider recovery of the same result only after a cryptographically
   sender-bound design can authenticate the same client and operation. An
   idempotency key, IP address or user agent alone does not prove possession.
6. At the API, check signature and claims, then check revocation and grants.
   Cap effective authorization at the intersection of client policy, requested
   scopes, current role grants and the target resource. Explicit account
   suspension and session revocation precede all grants.

Use secret management for signing keys, database credentials and notification
provider credentials. Version keys and configuration intentionally. Keep token
digests and protected audit data out of developer fixtures. Test negative
audience and scope combinations, concurrent redemption, stale grants, Redis
failover and key rotation before activating a second client.

See [incident response](incidents.md) for the containment target and recovery
procedure.
