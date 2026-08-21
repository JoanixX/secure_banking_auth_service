# Secure Banking Auth Service — Rust identity service, threat model first

A reference implementation of a token-based identity service for a microservice estate,
written in Rust on Axum with PostgreSQL and Redis. The security design — Argon2id hashing,
short-lived access tokens with a JTI, opaque rotating refresh tokens, and a Redis
revocation list — is fully specified and partly built. **The HTTP handlers are still
scaffolding: `/register`, `/login` and `/refresh` return simulated responses and do not
touch the database.** Read this as a documented design with working security primitives,
not as a deployable auth service.

**Design notes:** [docs/architecture_decision_record.md](docs/architecture_decision_record.md) · [docs/system_flow.md](docs/system_flow.md) · **License:** MIT

## Results

No benchmarks and no security tests exist. What can be verified is which parts of the
design are actually built, so that is what this table reports — each row is checkable by
opening the named file.

| Component | Status | Evidence |
|---|---|---|
| Argon2id hashing + verification | Implemented | `backend/src/infra/security/hashing.rs` |
| JWT issuance with `sub`/`role`/`exp`/`iat`/`jti` | Implemented | `backend/src/infra/security/token.rs` |
| JWT validation middleware (Bearer, 401 on failure) | Implemented, **not applied to any route** | `backend/src/api/middleware/mod.rs` |
| Typed domain entities (`User`, `UserRole`) with `password_hash` never serialized | Implemented | `backend/src/domain/user.rs` |
| Structured JSON logging (Bunyan) | Implemented | `backend/src/utils/telemetry.rs` |
| Postgres + Redis connection pools | Implemented | `backend/src/infra/db/`, `backend/src/infra/cache/` |
| Request DTO validation rules (email format, ≥8 char password) | Declared, **never invoked** | `backend/src/api/dtos/auth.rs` |
| `UserRepository` port | Trait defined, **no adapter implements it** | `backend/src/infra/repo/user_repo.rs` |
| `register` / `login` / `refresh` handlers | **Scaffolding — return simulated strings** | `backend/src/api/routes/auth.rs` |
| Refresh-token rotation and reuse detection | **Not implemented** — a random UUID is returned and never stored | `backend/src/infra/security/token.rs` |
| Redis JTI blacklist / logout | **Not implemented** — Redis is connected but never written to | `backend/src/infra/cache/mod.rs` |
| Rate limiting | **Not implemented** | — |
| Database migrations | **None in repository** | — |
| Tests | **None in repository** | — |

Reproduce: `cd backend && cargo build` (compiles), then `docker-compose -f infrastructure/docker-compose.yml up --build` to bring up the stack.

## How it works

- **Argon2id over bcrypt**, isolated behind one module so the algorithm can be swapped in
  a single file. Argon2 is memory-hard, which is what makes GPU and ASIC brute-forcing
  expensive rather than merely slow; bcrypt's fixed small memory footprint does not.
- **Access tokens are stateless and short (15 min default); refresh tokens are opaque and
  stateful.** A stolen access token expires on its own; a stolen refresh token can be
  revoked because the server holds the authoritative copy. This split is the reason for
  running two token types instead of one long-lived JWT.
- **Every JWT carries a `jti`.** JWTs cannot be revoked before expiry by design, so the
  claim set includes a unique token id specifically so a Redis blacklist keyed by `jti`,
  with a TTL equal to the remaining token lifetime, can cancel one without a database
  lookup on the hot path. The `jti` is issued today; the blacklist that consumes it is
  not built yet.
- **`role` is embedded in the claims** so authorization decisions do not require a
  database round trip. The cost is that a role change does not take effect until the
  access token expires — acceptable at a 15-minute lifetime, and the reason the lifetime
  is short.
- **The user entity marks `password_hash` as `skip_serializing`**, so a hash cannot leak
  through a JSON response even if a handler accidentally returns the whole entity. This is
  a type-level guarantee rather than a review convention.
- **Configuration fails fast at startup** (`config/mod.rs`): the process refuses to boot
  on a missing database URL or JWT secret rather than surfacing the fault mid-request.

## Quick start

```bash
docker-compose -f infrastructure/docker-compose.yml up --build
```

- API: `http://localhost:3000` — routes are nested under `/api/v1/auth`
- Frontend demo (static, nginx): `http://localhost:8080`

Configuration is read from `AUTH_`-prefixed environment variables and an optional
`config/default.toml`. `AUTH_DATABASE_URL`, `AUTH_REDIS_URL` and `AUTH_JWT_SECRET` are
required; port, access-token lifetime and refresh-token lifetime default to 3000, 15
minutes and 7 days.

## Data & provenance

No datasets. The service stores user records — email, Argon2id hash, role, active flag,
timestamps — in PostgreSQL, and is designed to store refresh tokens and revoked JTIs in
Redis with TTLs. Nothing is persisted today because the handlers are scaffolding. The
compose file ships development credentials in plaintext; they are placeholders and are
unsafe outside a local machine.

## Limitations

- **This service does not authenticate anyone yet.** `/register` returns `201 usuario
  registrado (simulado)` without writing a row; `/login` returns `200` without checking a
  password or issuing a token. Anything below the handler layer is real; the layer that
  would wire it together is not.
- **The auth middleware is written but never mounted.** `configure_routes` nests only the
  three public auth routes, so no endpoint is actually protected, and the middleware path
  is unexercised.
- **DTO validation never runs.** `RegisterRequest` derives `Validate` with email and
  length rules, but the handler uses a plain `Json` extractor and never calls `.validate()`
  — the rules are documentation at present, not enforcement.
- **Refresh-token rotation, reuse detection and the revocation blacklist are the core of
  the stated threat model and none of them are implemented.** The refresh token is a
  freshly generated UUID that is returned to the client and immediately forgotten, so it
  cannot be validated, rotated, or revoked.
- **JWT validation uses `Validation::default()`**, which checks expiry and signature but
  no issuer or audience, so a token minted by any service sharing the secret is accepted.
- **No rate limiting, no migrations, no tests, no CI.** There is nothing to stop a
  brute-force attempt against login once it is implemented, no schema to create the
  `users` table the repository trait implies, and no automated check that any of the
  security primitives behave as described.
- **The secret is symmetric (HS256) and shared.** Every service that verifies a token can
  also mint one; an asymmetric scheme would be needed before distributing verification
  beyond a trust boundary.

## License

MIT
