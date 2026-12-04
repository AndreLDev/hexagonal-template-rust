# Rust Template — Hexagonal Architecture

**English** | [Português](README.pt-BR.md)

[![CI](https://github.com/AndreLDev/hexagonal-template-rust/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AndreLDev/hexagonal-template-rust/actions/workflows/ci.yml)

Reference template in **Rust (edition 2024)** following Explicit Architecture (DDD + Hexagonal +
Onion + Clean + CQRS), inspired by [pharos-rs](https://github.com/lisboaigor/pharos-rs).
Example domain: **Users** — sign-up, email verification, login with lockout after failed attempts,
password change/reset, roles, authorization and multi-tenancy.

Database-agnostic through **sqlx**: **PostgreSQL, SQLite and in-memory**, all held to the same
contract test suite, plus a tool that migrates data between databases, verified by checksum.
The binary only ships the drivers enabled through Cargo features.

**Production-ready from day one:** authorization in the use cases, session revocation, rate
limiting, security headers, a least-privilege database user, a hardened `docker compose` (Caddy +
HTTPS, encrypted backups) and a CI that pins actions, audits dependencies and publishes images.
These came from taking a project built on this template to production; see
[What production taught us](#what-production-taught-us).

Architecture decisions: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Deploy and backups:
[docs/OPERATIONS.md](docs/OPERATIONS.md).
There is an equivalent C# implementation, [hexagonal-template-csharp](https://github.com/AndreLDev/hexagonal-template-csharp),
with the same schema and the same password-hash format.

## Structure

```
crates/kernel             shared kernel: AppError, TenantId, Clock, IdGenerator, role names (no I/O)
crates/users-domain       User, Role, Email, password policy, tokens, session rule (no I/O, no async)
crates/users-application  use cases + authorization (Requester) + ports (traits) + outbox
crates/users-infra        adapters: in-memory, sqlx (Postgres/SQLite), PBKDF2, email, snapshot
crates/users-http         HTTP adapter (axum): translates HTTP <-> use cases, issues the JWT
crates/web-common         shared HTTP pieces: JWT, tenant, Problem Details, rate limit, headers
crates/app                composition root: wiring, `migrate` command, DB hardening, session guard
tools/data-migrator       copies data between databases and verifies it
tools/dev/check.sh        fmt + clippy + per-database build + all tests, inside Docker
deploy/                   Caddyfile and the encrypted backup container
```

## Running

```powershell
cargo run -p app
```

SQLite by default (`sqlite://template.db`); on startup it applies migrations, creates the `admin`
role and, with `ADMIN_EMAIL`/`ADMIN_PASSWORD`, the first administrator. For Postgres:

```powershell
$env:DATABASE_URL="postgres://postgres:postgres@localhost/app"; cargo run -p app --no-default-features --features postgres
```

Main variables (all in [`.env.example`](.env.example)): `DATABASE_URL`, `PORT` (8080), `JWT_SECRET`,
`ADMIN_EMAIL`/`ADMIN_PASSWORD`, `OPEN_REGISTRATION` (true), `DB_MAX_CONNECTIONS` (5), `RUST_LOG`.
In production: `template-api migrate` prepares the database and exits, and the server runs with
`SETUP_ON_START=false` (that is what `docker-compose.yml` does).

## Tests

```powershell
cargo test --workspace --all-features
```

The contract suite always runs against in-memory and SQLite. To include Postgres, set
`TEST_POSTGRES_URL` (e.g. `postgres://postgres:postgres@localhost:5432/postgres`); each test
creates its own database.

On Windows without the C++ Build Tools / Windows SDK, run everything in Docker (Git Bash):

```bash
bash tools/dev/check.sh
```

## Deploy

One VM with `docker compose`: Postgres, the API, Caddy (automatic HTTPS) and daily encrypted
backups. CI publishes the images to the GHCR, so the server never compiles:

```bash
cp .env.example .env   # fill it in
docker compose pull && docker compose up -d
```

Step by step, backups and restore: [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Migrating data between databases

```powershell
cargo run -p data-migrator -- copy sqlite://template.db postgres://postgres:postgres@localhost/app
```

Requires an empty target, applies migrations, copies everything and verifies row count + checksum per table.

## API

`X-Tenant-Id: <guid>` selects the tenant; without it, the installation's default tenant
(`DEFAULT_TENANT_ID`) is used. Authenticated routes take `Authorization: Bearer <token>`.
Errors follow Problem Details.

| Method | Route | Who | |
|---|---|---|---|
| POST | `/api/auth/register` | anyone (if `OPEN_REGISTRATION`) | `{ email, name, password }` → 201 |
| POST | `/api/auth/verify-email` | anyone | `{ email, token }` |
| POST | `/api/auth/login` | anyone | `{ email, password }` → `{ token, expiresAt, user }` |
| GET | `/api/auth/me` | signed in | own data |
| POST | `/api/auth/change-password` | signed in | `{ currentPassword, newPassword }`; ends the other sessions |
| POST | `/api/auth/forgot-password` | anyone | `{ email }` → always 202 |
| POST | `/api/auth/reset-password` | anyone | `{ email, token, newPassword }` |
| GET | `/api/users?page&pageSize&search&status` | admin | paged list with roles |
| GET | `/api/users/{id}` | self or admin | details with roles |
| PUT | `/api/users/{id}/name` | self or admin | `{ name }` |
| POST | `/api/users/{id}/deactivate` · `/reactivate` | admin | deactivating ends the sessions |
| POST/DELETE | `/api/users/{id}/roles/{roleId}` | admin | assign / revoke role |
| GET/POST | `/api/roles` | admin | `{ name, description }` |
| POST | `/api/admin/users` | admin | `{ email, name, password, role }`: account already verified |
| GET | `/health` | anyone | `{ "status": "ok" }` |

## Adding a new module

1. Copy the `users-*` crates as a starting point (`<name>-domain`, `-application`, `-infra`, `-http`).
2. Domain and application **without** infrastructure dependencies; ports are traits in the application layer.
3. **Authorization in the use case:** the first line of every protected use case checks the
   requester (`by.require_admin()?` and friends). The HTTP adapter only builds the requester from
   the JWT. Role names the code decides on go into `kernel::roles`.
4. Pass the tenant explicitly to every port; save the aggregate and its outbox messages in one transaction.
5. Prefix tables with the module name; add migrations for each database under `migrations/<database>`.
   History tables (ledgers, audit) go into `APPEND_ONLY` in `crates/app/src/hardening.rs`.
6. Declare the sensitive routes in a `route_policy` (login, public writes, secret links) and chain
   it in `crates/app/src/main.rs`.
7. Add the crates to the architecture tests (`crates/app/tests/architecture.rs`) and the scenarios
   (including permissions) to the contract suite.

## What production taught us

A real project (a store's site and back office) was built from this template and put in production.
What it needed and the template did not have is now here:

| Lesson | Where it lives now |
|---|---|
| No route can be left open by forgetting a check: authorization belongs to the use case, covered by contract tests | `users-application/src/authz.rs`, scenario `so_o_admin_gerencia_usuarios_e_papeis` |
| A JWT alone cannot be revoked: changing the password, deactivating or losing a role must end open sessions | `sessions_valid_after` + `SessionGuard` (cached 30 s) |
| Login and public forms get brute-forced | per-IP rate limit (IPv6 by /64), `Retry-After`, `RoutePolicy` per adapter |
| A bug in the API must not be able to drop the database or rewrite history | `migrate` command with the owner; API with a least-privilege user (`hardening.rs`) |
| Secrets end up in logs | email body only logged in dev; secret links redacted |
| Builds break when one database feature is off | CI builds `sqlite` and `postgres` separately |
| Supply chain | actions pinned by SHA, Dependabot grouped, `cargo audit` in CI |
| Small VMs (1 GB) | pool size via `DB_MAX_CONNECTIONS`, images built by CI (amd64 + arm64), no compiling on the server |
| Backups that nobody can read if the server leaks | daily `pg_dump` encrypted with `age` (public key on the server) |
