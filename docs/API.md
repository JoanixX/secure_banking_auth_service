# API reference

Local development uses `http://localhost:3000`. The first-party API uses JSON.
See the [OAuth and OpenID Connect contract](oidc.md) for the separate browser
flow, form encoding, discovery, client administration and delegated bearers.
The [client credentials guide](service-clients.md) covers service registration,
secret rotation, report scopes and token revocation.

The [account portal contract](browser-sessions.md#http-contract) covers
`/account` and `/bff/*`. Its cookie authenticates only the browser backend.
Browser routes reject client-supplied bearer tokens.
[Passwordless sign-in](passkeys.md#passwordless-sign-in) starts without a
session at `POST /bff/passkeys/login/start`. A successful assertion and any
required administrator TOTP at `POST /bff/passkeys/login/finish` open a
browser session. [Passkey management](passkeys.md#http-contract) requires a
live session for enrollment, listing and withdrawal.

Authenticated `/api/v1` endpoints expect the access token in an `Authorization` header.

```
Authorization: Bearer <access_token>
```

The scheme is matched case-insensitively. Endpoints that also require a
permission list it in the table below; the permission is resolved from the
caller's role on every request, so a grant edit takes effect without waiting for
tokens to expire.

See [application and team access](#application-and-team-access) and the
[incident and recovery endpoints](incident-api.md). The public portfolio
runner exposes only `/health`, `/demo/replay` and `/demo/logout`.

## Endpoints

| Method | Path | Auth | Permission | Request body | Success | Failure |
|---|---|---|---|---|---|---|
| GET | `/health` | none | — | — | `200` `{"status":"ok"}` | — |
| POST | `/api/v1/admin/invitations` | admin or super admin bearer | `users:write` | `{"email","proof"}` | `201` [Invitation](#invitation) | [Proof errors](#administrative-step-up), `403` `permission_denied`, `409` `email_already_registered`, `422` `validation_failed` |
| POST | `/api/v1/admin/invitations/{id}/revoke` | admin or super admin bearer | `users:write` | `{"proof"}` | `204` no body | [Proof errors](#administrative-step-up), `400` `invalid_invitation`, `403` `permission_denied` |
| POST | `/api/v1/auth/register` | invitation | — | `{"email","password","invitation_token"}` | `201` [User](#user) | `400` `invalid_invitation` or `bad_request`, `422` `validation_failed` |
| POST | `/api/v1/auth/login` | none | — | `{"email","password","totp"?}` | `200` [Tokens](#tokens) | [Login errors](#administrator-login), `403` `account_deactivated`, `422` `validation_failed` |
| POST | `/api/v1/auth/refresh` | none | — | `{"refresh_token"}` | `200` [Tokens](#tokens) | `401` `invalid_refresh_token`, `401` `refresh_token_reuse_detected`, `403` `account_deactivated` |
| POST | `/api/v1/auth/logout` | bearer | — | `{"refresh_token"?}` | `204` no body | `401` `unauthenticated`, `401` `token_revoked` |
| POST | `/api/v1/auth/logout-all` | bearer | — | — | `204` no body | `401` `unauthenticated`, `401` `token_revoked` |
| POST | `/api/v1/auth/change-password` | bearer | — | `{"current_password","new_password"}` | `204` no body | `401` `invalid_credentials`, `422` `validation_failed` |
| GET | `/api/v1/me` | bearer | `profile:read` | — | `200` [Profile](#profile) | `401` `unauthenticated`, `403` `permission_denied` |
| GET | `/api/v1/admin/users` | bearer | `users:read` | — | `200` [User](#user)`[]` | `403` `permission_denied` |
| GET | `/api/v1/admin/users/{id}` | bearer | `users:read` | — | `200` [User](#user) | `403` `permission_denied`, `404` `user_not_found` |
| PATCH | `/api/v1/admin/users/{id}/role` | bearer | `users:write` | `{"role","proof"}` | `200` [User](#user) | [Proof errors](#administrative-step-up), `403` `permission_denied`, `404` `user_not_found`, `422` `validation_failed` |
| PATCH | `/api/v1/admin/users/{id}/status` | bearer | `users:write` | `{"is_active","proof"}` | `200` [User](#user) | [Proof errors](#administrative-step-up), `403` `permission_denied`, `404` `user_not_found`, `422` `validation_failed` |
| GET | `/api/v1/admin/users/{id}/sessions` | bearer | `sessions:read` | — | `200` [Session](#session)`[]` | `403` `permission_denied`, `404` `user_not_found` |
| POST | `/api/v1/admin/users/{id}/revoke-sessions` | bearer | `sessions:revoke` | `{"proof"}` | `204` no body | [Proof errors](#administrative-step-up), `403` `permission_denied`, `404` `user_not_found` |
| GET | `/api/v1/admin/roles` | bearer | `roles:read` | — | `200` [RoleGrants](#rolegrants)`[]` | `403` `permission_denied` |
| PUT | `/api/v1/admin/roles/{role}/permissions` | bearer | `roles:write` | `{"expected_version","permissions":[…],"proof"}` | `204` no body | [Proof errors](#administrative-step-up), `400` `bad_request`, `403` `permission_denied`, `409` `policy_conflict`, `422` `validation_failed` |

`GET /api/v1/admin/users` accepts `limit` (default 50, clamped to 1–100) and
`offset` (default 0) as query parameters.

### Individual logout

`POST /api/v1/auth/logout` requires the caller's bearer and a JSON body.

| Body | Effect after 204 |
| --- | --- |
| `{}` | Deny only the presented JWT. A valid refresh credential can still issue a new pair. |
| `{"refresh_token":"<current refresh token>"}` | Also close the matching refresh family if the caller owns it. Unknown and foreign values reveal nothing about ownership. |

Send both credentials in one request when retiring a device. A repeat with
the denied bearer returns `401 token_revoked` while the JWT is otherwise
valid. A second call cannot add a refresh credential to the first decision.
The API keeps other access tokens valid, including tokens already issued by
the same family. Clear local credentials on sign-out. If ownership is uncertain
or an earlier request may have omitted the refresh token, authenticate again
and use `POST /api/v1/auth/logout-all` with no body.

A 204 confirms PostgreSQL committed the denial and `access.logout` audit
event, even if caching the denial failed. A Redis outage during authorization
blocks the request. See the [0018 upgrade notes](architecture.md#upgrade-through-migration-0018).

### Global withdrawal

A successful global withdrawal means PostgreSQL committed the new account
revision and session changes. A delayed Redis update can retry automatically.
If a response is lost, inspect the audit and session history before repeating
the command. A second withdrawal can close sessions opened in the meantime.

Migration 0017 replaces the private JWT claim `ver` with `rev`. Treat tokens
as opaque. Discard old access tokens and rotate an unspent standalone refresh
token or sign in again. See the [upgrade sequence](architecture.md#durable-revocation).

Any endpoint may also answer `400` `bad_request` if the body is not JSON of the
expected shape, or `500` `internal_error`.

## Request rules

| Field | Rule |
|---|---|
| `email` | Must be a valid address. Stored folded to lowercase, so `Casey@Bank.example` and `casey@bank.example` are one account. |
| `password` (register) | At least 8 characters. |
| `new_password` | At least 8 characters. |
| `role` | Role edits accept `admin`, `moderator`, `user`. Responses can also contain `super_admin`. |
| `expected_version` | Required UUID from the reviewed target role in [RoleGrants](#rolegrants). |
| `permissions[]` | Each entry must be one of the seven permission names below. An unrecognized name is rejected rather than dropped. |

## Administrative step-up

The following bearer operations require fresh operator proof on each write.

- Assign a global role, activate or deactivate an account, revoke sessions
  or replace global role permissions.
- Issue, replace or cancel an invitation.
- Change team membership, replace a manager's assignments or change
  application access for one or more members.

Include `proof` alongside the existing fields. For example, send this body
when changing a role.

```json
{
  "role": "moderator",
  "proof": {
    "password": "<operator password>",
    "totp": "<new six-digit administrator code>"
  }
}
```

For session and invitation revocation send only the outer `proof` field.
An administrator or super administrator must use a new TOTP step for each
request, including after login. A team manager signs in as an ordinary
`user` and supplies only their own current password. The same password
rule applies to a moderator with `sessions:revoke`.
The service derives the operator from the bearer. Only the caller's own
credentials can satisfy the check. Each operation needs its original
permission and still applies the target restrictions. Login or refresh
never opens a time window for privileged writes.

**Migration** — update clients before enabling these routes. Requests with
a missing or malformed proof return 400. A rejected password or spent code
returns 401. Administrator setup or code requirements use the existing
[login errors](#administrator-login). The same login budgets apply,
including 429 with `Retry-After` and 503 when the limiter is down. A code
can be spent even if the subsequent policy check or mutation fails.
Check the resulting state before retrying with a new code. Never log request
bodies or store credentials in HTTP examples or shell history.

The [account portal](browser-sessions.md#administrative-step-up) uses
a separate session-bound WebAuthn contract. These bearer requests carry
credentials directly and depend on trusted clients and TLS. They provide
no cryptographic binding between the operator's code and the request body.

## Administrator login

`POST /api/v1/auth/login` accepts `email` and `password`. Include `totp`
as a six-character decimal string for `admin` and `super_admin` accounts.
Preserve leading zeros. Send only the current code, never the setup key.
The service checks the password and account status before returning any
setup or factor challenge. See [operator enrollment](../README.md#enroll-an-administrator).

On success the response includes `Cache-Control: no-store` and the usual
token pair. The access token includes `mfa_verified`. A refresh inherits
the original sign-in proof. Administrator tokens and refresh chains without
that proof are rejected. A step can succeed once, including at enrollment.

All valid login requests spend capacity including wrong passwords, missing
codes and successful attempts. Allow five requests per normalized address
and thirty per socket IP in separate 60-second windows. On `429`, wait at
least the `Retry-After` seconds before submitting a fresh code.

## Response shapes

### Invitation

Issuance returns `Cache-Control: no-store` with a UUID `id`, an RFC 3339
`expires_at` and a single-use `invitation_token` (64 lowercase hex characters).
The issuer transfers the code privately. This version has no email provider.
Never put the code in a query string or log it.

An active administrator with `users:write` can issue a replacement for the
same normalized address. This rotates both the code and ID. To cancel a
pending invitation, POST to the revoke endpoint with its ID and a fresh
`proof` body. Other active administrators with the same permission may also
cancel it.

Registration requires the invited email, password and code. Missing fields and
extra fields such as `role` produce `400 bad_request`. A code with the wrong
length produces `422 validation_failed`. The same generic error covers unknown,
expired, replaced, revoked, spent or address-mismatched codes and issuers who
have lost authority, including an incident suspension. Successful
registration consumes the code and creates a `user` in one transaction.
Sign in separately to open a session.

### User

```json
{
  "id": "0f7d5f9a-1e3c-4f2b-9a5d-6c8e2b41d7aa",
  "email": "casey@bank.example",
  "role": "user",
  "is_active": true,
  "created_at": "2026-08-24T10:15:00Z",
  "updated_at": "2026-08-24T10:15:00Z"
}
```

The password hash is never included in any response.

### Tokens

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9…",
  "refresh_token": "3f1c…",
  "token_type": "Bearer",
  "expires_in": 900
}
```

`expires_in` is the access-token lifetime in seconds. The refresh token is an
opaque 64-character hex string, not a JWT, and cannot be decoded by the client.

### Profile

`GET /api/v1/me` returns the [User](#user) fields plus the caller's current
permissions, so a client can decide what to render without hard-coding the
role-to-permission mapping:

```json
{
  "id": "0f7d5f9a-1e3c-4f2b-9a5d-6c8e2b41d7aa",
  "email": "casey@bank.example",
  "role": "moderator",
  "is_active": true,
  "created_at": "2026-08-24T10:15:00Z",
  "updated_at": "2026-08-24T10:15:00Z",
  "permissions": ["profile:read", "sessions:read", "sessions:revoke", "users:read"]
}
```

### Session

```json
{
  "id": "1b2c…",
  "family_id": "9e8d…",
  "issued_at": "2026-08-24T10:15:00Z",
  "expires_at": "2026-08-31T10:15:00Z",
  "used_at": null,
  "revoked_at": null,
  "revoked_reason": null,
  "status": "active"
}
```

`status` is derived: `revoked`, then `rotated` (the token was exchanged),
then `expired`, otherwise `active`. `revoked_reason` is one of `logout`,
`logout_all`, `reuse_detected`, `password_changed`, `role_changed`,
`account_deactivated`, `incident`, `passkey_revoked`, `revision_upgrade` or
`admin_revoked`. The API omits token digests.

### Delegation audit

Migration 0016 records committed changes in the existing append-only
`security_audit` ledger. It adds a nullable `team_id` for historical scope.
The audit trail contains UUIDs and action names. It excludes invitation
addresses, raw codes, digests, passwords and TOTP values.

| Action | Actor and subject | Evidence |
| --- | --- | --- |
| `invitation.issued`, `invitation.replaced`, `invitation.revoked` | Acting administrator and issuer of the affected invitation | Invitation ID. Replacement records the previous ID before the new issuance. |
| `invitation.redeemed` | No authenticated actor. The subject is the newly created user. | Consumed invitation ID |
| `membership.member`, `membership.manager`, `membership.removed` | Operator and affected account | Team ID. Changing membership type removes the old seat first. |
| `assignment.added`, `assignment.removed` | Operator and assigned member | Team ID and manager ID in `evidence_id` |
| `access.viewer`, `access.approver`, `access.none` | Manager and assigned member | Team ID and manager ID in `evidence_id` |

Team changes inherit the authenticated operator only within the transaction.
Automatic cascades outside a team operation can have a null actor. Removing
an assignment ends its grant. Repeating the same grant creates no additional
role-change event. Failed or rolled-back mutations leave no success events.
A rejected attempt can still consume a login budget or TOTP step.

### RoleGrants

```json
[
  { "role": "super_admin", "version": "183417b4-4ac9-414e-b807-ef4768ed6be1", "permissions": ["profile:read", "roles:read", "roles:write", "sessions:read", "sessions:revoke", "users:read", "users:write"] },
  { "role": "admin", "version": "2577f89b-f92e-4e40-b7b5-364c99986154", "permissions": ["profile:read", "roles:read", "roles:write", "sessions:read", "sessions:revoke", "users:read", "users:write"] },
  { "role": "moderator", "version": "93e45aa8-d1e5-41fd-bc9b-d6bb66740151", "permissions": ["profile:read", "sessions:read", "sessions:revoke", "users:read"] },
  { "role": "user", "version": "95384f29-0f78-425c-8b98-fbc4e6732be5", "permissions": ["profile:read"] }
]
```

## Application and team access

All paths are relative to `/api/v1` and require a bearer token. Replace
`{scope}` with `applications/{application_id}/teams/{team_id}`. Use UUIDs for
IDs. The team must belong to the selected application. The server derives the
actor from the authenticated session. Membership, assignment and grant writes
require [operator proof](#administrative-step-up). Reads, permission checks
and creation of empty applications or teams retain their existing rules.

| Method and path | Caller | Input and success |
| --- | --- | --- |
| `POST /admin/applications` | Super administrator | `{"name":"Finance"}` → 201 with `id` and `name` |
| `GET /admin/applications` | Super administrator | 200 with an array of applications containing `id`, `name` and a `teams` array |
| `POST /admin/applications/{application_id}/teams` | Super administrator | `{"name":"Accounts payable"}` → 201 with `id` and `name` |
| `PUT /admin/{scope}/members/{user_id}` | Super administrator | `{"membership":"manager","proof":{…}}`, `member` or `absent` → 204 |
| `PUT /admin/{scope}/members` | Super administrator | `{"membership":"member","user_ids":["<uuid>"],"proof":{…}}` → 204 |
| `PUT /admin/{scope}/managers/{manager_id}/assignments` | Super administrator | `{"user_ids":["<uuid>"],"proof":{…}}` replaces the complete set → 204 |
| `GET /{scope}/members` | Super administrator or team manager | 200 with all members for a super administrator, or only the manager's assigned subjects. Each row has `user_id`, `email`, `is_manager`, `manager_id` and `access_role`. |
| `PUT /{scope}/members/{user_id}/access` | Assigned manager | `{"role":"viewer","proof":{…}}`, `approver` or `none` → 204 |
| `PUT /{scope}/members/access` | Assigned manager | `{"role":"viewer","user_ids":["<uuid>"],"proof":{…}}` → 204 |
| `GET /me/access` | Authenticated caller | 200 with own memberships, application and team names and IDs, `is_manager` and `access_role` |
| `POST /{scope}/check` | Authenticated caller | `{"permission":"payments:approve"}` or `payments:read` → 204 when granted, 403 otherwise |

Both batch routes accept 1–100 distinct user IDs and one common membership
or role. A batch costs one proof and modifies only the listed accounts.
Omitted accounts keep their state. An invalid enrollment, a duplicate ID
or a grant outside the manager's assignment rejects the entire batch.
Removing an absent membership is idempotent. The separate assignments
endpoint replaces the complete list and accepts an empty list.

For example, a manager can grant read access to two assigned members in
one `PUT /{scope}/members/access` request.

```json
{
  "user_ids": ["00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"],
  "role": "viewer",
  "proof": {"password": "<manager password>"}
}
```

Names are trimmed and must contain 1–100 printable characters. Application
names are unique globally and team names within an application. Invalid names,
duplicate names and conflicting assignments return 422. Malformed UUIDs and
unknown enum variants return 400. Missing authentication returns 401. A denied
operation, including a mismatched application/team pair, returns 403.

Only active accounts with the global `user` role can join a team. A manager can
manage up to 100 distinct ordinary members in a team. Each member has at most
one manager per team. Replacing the set retains grants for retained subjects
and removes grants for omitted subjects. An empty list withdraws the entire
delegation. Release a member before transferring them to another manager.
Removal, switching membership type, account deactivation or a global role
change away from `user` retires affected assignments. Restoring the old role
or reactivating the account requires fresh enrollment in the team.

A new assignment starts with `none`. A viewer can read and an approver can
read and approve. Management alone grants no payment privileges. A check
answers only for the caller at the time of the request. Payment execution,
batch ownership and separation of duties belong to the resource service.
Each [registered OAuth client](oidc.md) belongs to one application.
An application ID also identifies the resource audience. Run the
[delegation walkthrough](scoped-access.http) with one super administrator
and two invited users.

## Permissions

Grants live in the `role_permissions` table and are editable at runtime through
`PUT /api/v1/admin/roles/{role}/permissions`. A successful `204` replaces the
whole set. Reordering or repeating the same names leaves the policy version
unchanged. Each request still requires [fresh proof](#administrative-step-up).

1. Use `GET /api/v1/admin/roles` with `roles:read`. Keep the UUID from the
   matching `role` alongside the permissions shown to the operator. Treat
   the UUID as opaque. An editor without read access needs a reviewed
   snapshot from an authorized reader.
2. Send the complete desired set with `roles:write`. Include the reviewed
   UUID as `expected_version`. Missing, null or malformed values return
   `400 bad_request`. The example below edits the moderator in the
   [sample response](#rolegrants). Substitute live values.
3. On `409 policy_conflict`, reload and compare the current policy with
   the intended changes. Ask the operator to confirm a new replacement
   with fresh proof. Never automatically resend the previous set with
   a newly fetched version. A verified TOTP step is consumed even on
   conflict. If the response was lost, read the policy before retrying.

```json
{
  "expected_version": "93e45aa8-d1e5-41fd-bc9b-d6bb66740151",
  "permissions": ["profile:read", "sessions:read"],
  "proof": {"password": "<operator password>", "totp": "<fresh code>"}
}
```

Versions are per role. A stale UUID conflicts even if the submitted set
already matches the current grants. A successful edit returns no body.
Read the directory again before the next edit.

After a change commits, the next global permission check against the primary
uses the new policy or a later one, even with an existing JWT. For example,
removing `users:read` from `moderator` makes a subsequent authenticated
directory request return `403 permission_denied`. In-flight checks may finish
under the previous policy. A failed policy audit rolls back the change.

| Permission | Grants access to |
|---|---|
| `profile:read` | `GET /api/v1/me` |
| `users:read` | `GET /api/v1/admin/users`, `GET /api/v1/admin/users/{id}` |
| `users:write` | Issue and revoke invitations (admin or super admin), `PATCH /api/v1/admin/users/{id}/role`, `PATCH /api/v1/admin/users/{id}/status` |
| `sessions:read` | `GET /api/v1/admin/users/{id}/sessions` |
| `sessions:revoke` | `POST /api/v1/admin/users/{id}/revoke-sessions` |
| `roles:read` | `GET /api/v1/admin/roles` |
| `roles:write` | `PUT /api/v1/admin/roles/{role}/permissions` |

Only a super administrator may assign the `admin` role or edit an admin
account's role or active state. The global role editor preserves `roles:write`
for admins. The API blocks assignment of `super_admin`, changes to its grants
and role, account deactivation and administrative session revocation targeting
a super administrator. Super administrators can sign themselves out.

## Errors

Every failure uses one shape. `error` is a stable code a client may branch on;
`message` is for a human and is not stable.

```json
{ "error": "permission_denied", "message": "missing permission: users:read" }
```

| Code | Status | Meaning |
|---|---|---|
| `bad_request` | 400 | The body is not JSON of the expected shape. |
| `unauthenticated` | 401 | No token, a malformed `Authorization` header, or a token that failed signature, expiry, issuer or audience checks. |
| `invalid_credentials` | 401 | Unknown account, wrong password, invalid or reused authenticator code. |
| `mfa_setup_required` | 401 | No active factor or unexpired setup. Contact the provisioning operator. |
| `mfa_required` | 401 | Submit a fresh authenticator code with the credentials. |
| `login_throttled` | 429 | Login budget exhausted. Read `Retry-After`. |
| `login_unavailable` | 503 | Limiter unavailable or login hash capacity exhausted. Back off before retrying. |
| `invalid_refresh_token` | 401 | The refresh token is unknown, revoked, or expired. |
| `refresh_token_reuse_detected` | 401 | A refresh token was presented twice. The whole chain has been revoked and a fresh sign-in is required. |
| `token_revoked` | 401 | The access token was withdrawn — by a sign-out, a password change, a role change, a deactivation, or a detected theft. |
| `account_deactivated` | 403 | The account exists and the password is right, but it is disabled. |
| `permission_denied` | 403 | The caller is identified but their role lacks the permission the route requires. |
| `user_not_found` | 404 | No user with that id. |
| `invalid_invitation` | 400 | The invitation is invalid or unavailable. |
| `email_already_registered` | 409 | The address is taken. |
| `policy_conflict` | 409 | The reviewed version differs from the current target role. Reload and review the policy. |
| `validation_failed` | 422 | A field broke a stated rule. |
| `internal_error` | 500 | Something failed server-side. The cause is logged, never returned. |

A malformed path segment or query parameter — a user id that is not a UUID, a
non-numeric `limit` — answers `400` `bad_request` in the same envelope. Axum's
built-in rejections would answer with a plain-text body, so they are wrapped to
keep the service to one error shape.

Two responses do not carry the envelope, both produced by the router before any
handler runs: a path that matches no route answers `404` with an empty body, and
a known path with the wrong method answers `405`. The `404` case includes
`/api/v1/admin`: the permission guards are attached with `route_layer`, so they
do not run for unmatched paths and cannot turn a typo into an authorization
error.

## Status code choices

A few of these are worth stating explicitly, because the alternative is
defensible and the reasoning is the point:

- **Unknown address and wrong password both answer `401 invalid_credentials`.**
  A `404` for the first would let anyone check whether an address has an
  account. The service also verifies against a decoy hash on the unknown path
  so the two do not differ measurably in time either.
- **A disabled account answers `403`, not `401`.** The credentials were correct;
  what failed is authorization, and a client should stop retrying rather than
  prompt for the password again.
- **Reuse detection answers `401` with its own code rather than a generic
  one.** A client that sees `refresh_token_reuse_detected` knows its whole
  session is gone and must sign in again, whereas `invalid_refresh_token` may
  just mean the token aged out.
