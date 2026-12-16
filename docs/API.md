# API reference

Base URL in local development: `http://localhost:3000`. All request and response
bodies are JSON.

Authenticated endpoints expect the access token in an `Authorization` header:

```
Authorization: Bearer <access_token>
```

The scheme is matched case-insensitively. Endpoints that also require a
permission list it in the table below; the permission is resolved from the
caller's role on every request, so a grant edit takes effect without waiting for
tokens to expire.

## Endpoints

| Method | Path | Auth | Permission | Request body | Success | Failure |
|---|---|---|---|---|---|---|
| GET | `/health` | none | — | — | `200` `{"status":"ok"}` | — |
| POST | `/api/v1/admin/invitations` | admin bearer | `users:write` | `{"email"}` | `201` [Invitation](#invitation) | `403` `permission_denied`, `409` `email_already_registered`, `422` `validation_failed` |
| POST | `/api/v1/admin/invitations/{id}/revoke` | admin bearer | `users:write` | — | `204` no body | `400` `invalid_invitation`, `403` `permission_denied` |
| POST | `/api/v1/auth/register` | invitation | — | `{"email","password","invitation_token"}` | `201` [User](#user) | `400` `invalid_invitation` or `bad_request`, `422` `validation_failed` |
| POST | `/api/v1/auth/login` | none | — | `{"email","password"}` | `200` [Tokens](#tokens) | `401` `invalid_credentials`, `403` `account_deactivated`, `422` `validation_failed` |
| POST | `/api/v1/auth/refresh` | none | — | `{"refresh_token"}` | `200` [Tokens](#tokens) | `401` `invalid_refresh_token`, `401` `refresh_token_reuse_detected`, `403` `account_deactivated` |
| POST | `/api/v1/auth/logout` | bearer | — | `{"refresh_token"?}` | `204` no body | `401` `unauthenticated`, `401` `token_revoked` |
| POST | `/api/v1/auth/logout-all` | bearer | — | — | `204` no body | `401` `unauthenticated`, `401` `token_revoked` |
| POST | `/api/v1/auth/change-password` | bearer | — | `{"current_password","new_password"}` | `204` no body | `401` `invalid_credentials`, `422` `validation_failed` |
| GET | `/api/v1/me` | bearer | `profile:read` | — | `200` [Profile](#profile) | `401` `unauthenticated`, `403` `permission_denied` |
| GET | `/api/v1/admin/users` | bearer | `users:read` | — | `200` [User](#user)`[]` | `403` `permission_denied` |
| GET | `/api/v1/admin/users/{id}` | bearer | `users:read` | — | `200` [User](#user) | `403` `permission_denied`, `404` `user_not_found` |
| PATCH | `/api/v1/admin/users/{id}/role` | bearer | `users:write` | `{"role"}` | `200` [User](#user) | `403` `permission_denied`, `404` `user_not_found`, `422` `validation_failed` |
| PATCH | `/api/v1/admin/users/{id}/status` | bearer | `users:write` | `{"is_active"}` | `200` [User](#user) | `403` `permission_denied`, `404` `user_not_found`, `422` `validation_failed` |
| GET | `/api/v1/admin/users/{id}/sessions` | bearer | `sessions:read` | — | `200` [Session](#session)`[]` | `403` `permission_denied`, `404` `user_not_found` |
| POST | `/api/v1/admin/users/{id}/revoke-sessions` | bearer | `sessions:revoke` | — | `204` no body | `403` `permission_denied`, `404` `user_not_found` |
| GET | `/api/v1/admin/roles` | bearer | `roles:read` | — | `200` [RoleGrants](#rolegrants)`[]` | `403` `permission_denied` |
| PUT | `/api/v1/admin/roles/{role}/permissions` | bearer | `roles:write` | `{"permissions":[…]}` | `204` no body | `403` `permission_denied`, `422` `validation_failed` |

`GET /api/v1/admin/users` accepts `limit` (default 50, clamped to 1–100) and
`offset` (default 0) as query parameters.

`POST /api/v1/auth/logout` requires a JSON body. Send `{}` to deny only the
current access token, or include `refresh_token` to close the rotation chain it
belongs to as well. `POST /api/v1/auth/logout-all` takes no body and ends every
session the caller holds, on every device.

Any endpoint may also answer `400` `bad_request` if the body is not JSON of the
expected shape, or `500` `internal_error`.

## Request rules

| Field | Rule |
|---|---|
| `email` | Must be a valid address. Stored folded to lowercase, so `Casey@Bank.example` and `casey@bank.example` are one account. |
| `password` (register) | At least 8 characters. |
| `new_password` | At least 8 characters. |
| `role` | One of `admin`, `moderator`, `user`. |
| `permissions[]` | Each entry must be one of the seven permission names below. An unrecognized name is rejected rather than dropped. |

## Response shapes

### Invitation

Issuance returns `Cache-Control: no-store` with a UUID `id`, an RFC 3339
`expires_at` and a single-use `invitation_token` (64 lowercase hex characters).
The issuer transfers the code privately. This version has no email provider.
Never put the code in a query string or log it.

An active administrator with `users:write` can issue a replacement for the
same normalized address. This rotates both the code and ID. To cancel a
pending invitation, POST to the revoke endpoint with its ID. Other active
administrators with the same permission may also cancel it.

Registration requires the invited email, password and code. Missing fields and
extra fields such as `role` produce `400 bad_request`. A code with the wrong
length produces `422 validation_failed`. The same generic error covers unknown,
expired, replaced, revoked, spent or address-mismatched codes and issuers who
have lost authority. Successful registration consumes the code and creates a
`user` in one transaction. Sign in separately to open a session.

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
`account_deactivated` or `admin_revoked`. The token digest is never returned:
an operator is shown that a session exists, never how to present it.

### RoleGrants

```json
[
  { "role": "admin", "permissions": ["profile:read", "roles:read", "roles:write", "sessions:read", "sessions:revoke", "users:read", "users:write"] },
  { "role": "moderator", "permissions": ["profile:read", "sessions:read", "sessions:revoke", "users:read"] },
  { "role": "user", "permissions": ["profile:read"] }
]
```

## Permissions

Grants live in the `role_permissions` table and are editable at runtime through
`PUT /api/v1/admin/roles/{role}/permissions`. The values below are what
`migrations/0003_role_permissions.sql` seeds.

| Permission | Grants access to |
|---|---|
| `profile:read` | `GET /api/v1/me` |
| `users:read` | `GET /api/v1/admin/users`, `GET /api/v1/admin/users/{id}` |
| `users:write` | Issue and revoke invitations (admin only), `PATCH /api/v1/admin/users/{id}/role`, `PATCH /api/v1/admin/users/{id}/status` |
| `sessions:read` | `GET /api/v1/admin/users/{id}/sessions` |
| `sessions:revoke` | `POST /api/v1/admin/users/{id}/revoke-sessions` |
| `roles:read` | `GET /api/v1/admin/roles` |
| `roles:write` | `PUT /api/v1/admin/roles/{role}/permissions` |

One rail is enforced in code rather than in data: the `admin` role cannot be
saved without `roles:write`, because removing it would leave no way to edit
grants through the API again.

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
| `invalid_credentials` | 401 | Wrong password, or no account with that address. The two are deliberately indistinguishable. |
| `invalid_refresh_token` | 401 | The refresh token is unknown, revoked, or expired. |
| `refresh_token_reuse_detected` | 401 | A refresh token was presented twice. The whole chain has been revoked and a fresh sign-in is required. |
| `token_revoked` | 401 | The access token was withdrawn — by a sign-out, a password change, a role change, a deactivation, or a detected theft. |
| `account_deactivated` | 403 | The account exists and the password is right, but it is disabled. |
| `permission_denied` | 403 | The caller is identified but their role lacks the permission the route requires. |
| `user_not_found` | 404 | No user with that id. |
| `invalid_invitation` | 400 | The invitation is invalid or unavailable. |
| `email_already_registered` | 409 | The address is taken. |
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
