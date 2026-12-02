# Rust Template — Hexagonal Architecture

**English** | [Português](README.pt-BR.md)

[![CI](https://github.com/AndreLDev/hexagonal-template-rust/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AndreLDev/hexagonal-template-rust/actions/workflows/ci.yml)

Reference template in **Rust (edition 2024)** following Explicit Architecture (DDD + Hexagonal +
Onion + Clean + CQRS), inspired by [pharos-rs](https://github.com/lisboaigor/pharos-rs).
Example domain: **Users** — sign-up, email verification, login with lockout after failed attempts,
password change/reset, roles and multi-tenancy.

Database-agnostic through **sqlx**: **PostgreSQL, SQLite and in-memory**, all held to the same
contract test suite, plus a tool that migrates data between databases, verified by checksum.
The binary only ships the drivers enabled through Cargo features.

Architecture decisions: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) (in Portuguese).
There is an equivalent C# implementation, [hexagonal-template-csharp](https://github.com/AndreLDev/hexagonal-template-csharp),
with the same schema, the same API and the same password-hash format.

## Structure

```
crates/kernel             shared kernel: AppError, TenantId, Clock, IdGenerator (no I/O)
crates/users-domain       User, Role, Email, password policy, tokens (no I/O, no async)
crates/users-application  use cases + ports (traits) + outbox
crates/users-infra        adapters: in-memory, sqlx (Postgres/SQLite), PBKDF2, email, snapshot
crates/users-http         HTTP adapter (axum)
crates/app                composition root
tools/data-migrator       copies data between databases and verifies it
```

## Running

```powershell
cargo run -p app
```

SQLite by default (`sqlite://template.db`). For Postgres:

```powershell
$env:DATABASE_URL="postgres://postgres:postgres@localhost/app"; cargo run -p app --no-default-features --features postgres
```

Environment variables: `DATABASE_URL` (`memory:`, `sqlite://...`, `postgres://...`), `PORT` (3000), `RUST_LOG`.

## Tests

```powershell
cargo test --workspace --all-features
```

The contract suite always runs against in-memory and SQLite. To include Postgres, set
`TEST_POSTGRES_URL` (e.g. `postgres://postgres:postgres@localhost:5432/postgres`); each test
creates its own database.

On Windows without the C++ Build Tools / Windows SDK, build in Docker:

```powershell
docker run --rm -v "${PWD}:/work" -w /work rust:1-slim cargo test --workspace --all-features
```

## Migrating data between databases

```powershell
cargo run -p data-migrator -- copy sqlite://template.db postgres://postgres:postgres@localhost/app
```

Requires an empty target, applies migrations, copies everything and verifies row count + checksum per table.

## API

Every `/api/*` route requires `X-Tenant-Id: <guid>`. Errors follow Problem Details.

| Method | Route | |
|---|---|---|
| POST | `/api/auth/register` | `{ email, name, password }` → 201 |
| POST | `/api/auth/verify-email` | `{ email, token }` |
| POST | `/api/auth/login` | `{ email, password }` → `{ userId }` |
| POST | `/api/auth/forgot-password` | `{ email }` → always 202 |
| POST | `/api/auth/reset-password` | `{ email, token, newPassword }` |
| GET | `/api/users?page&pageSize&search&status` | paged list |
| GET | `/api/users/{id}` | details with roles |
| PUT | `/api/users/{id}/name` | `{ name }` |
| POST | `/api/users/{id}/change-password` | `{ currentPassword, newPassword }` |
| POST | `/api/users/{id}/deactivate` · `/reactivate` | |
| POST/DELETE | `/api/users/{id}/roles/{roleId}` | assign / revoke role |
| GET/POST | `/api/roles` | `{ name, description }` |

## Adding a new module

1. Copy the `users-*` crates as a starting point (`<name>-domain`, `-application`, `-infra`, `-http`).
2. Domain and application **without** infrastructure dependencies; ports are traits in the application layer.
3. Pass the tenant explicitly to every port; save the aggregate and its outbox messages in one transaction.
4. Prefix tables with the module name; add migrations for each database under `migrations/<database>`.
5. Add the crates to the architecture tests (`crates/app/tests/architecture.rs`) and to the contract suite.
