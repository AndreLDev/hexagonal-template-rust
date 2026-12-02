# Template Rust — Arquitetura Hexagonal

[English](README.md) | **Português**

[![CI](https://github.com/AndreLDev/hexagonal-template-rust/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AndreLDev/hexagonal-template-rust/actions/workflows/ci.yml)

Template de referência em **Rust (edition 2024)** seguindo Explicit Architecture (DDD + Hexagonal +
Onion + Clean + CQRS), inspirado no [pharos-rs](https://github.com/lisboaigor/pharos-rs).
Domínio de exemplo: **Usuários** — cadastro, verificação de e-mail, login com bloqueio por
tentativas, troca/reset de senha, papéis e multi-tenant.

Banco agnóstico via **sqlx**: **PostgreSQL, SQLite e memória**, com a mesma suíte de contrato para
todos e uma ferramenta de migração de dados entre bancos verificada por checksum. O binário só leva
os drivers habilitados por feature.

Decisões de arquitetura: [docs/ARCHITECTURE.pt-BR.md](docs/ARCHITECTURE.pt-BR.md).
Existe uma implementação equivalente em C#, [hexagonal-template-csharp](https://github.com/AndreLDev/hexagonal-template-csharp), com o mesmo schema, a mesma API e o mesmo formato de hash de senha.

## Estrutura

```
crates/kernel             shared kernel: AppError, TenantId, Clock, IdGenerator (sem I/O)
crates/users-domain       User, Role, Email, política de senha, tokens (sem I/O, sem async)
crates/users-application  casos de uso + ports (traits) + outbox
crates/users-infra        adapters: memória, sqlx (Postgres/SQLite), PBKDF2, e-mail, snapshot
crates/users-http         adapter HTTP (axum)
crates/app                composition root
tools/data-migrator       copia dados entre bancos e verifica
```

## Rodando

```powershell
cargo run -p app
```

SQLite por padrão (`sqlite://template.db`). Para Postgres:

```powershell
$env:DATABASE_URL="postgres://postgres:postgres@localhost/app"; cargo run -p app --no-default-features --features postgres
```

Variáveis: `DATABASE_URL` (`memory:`, `sqlite://...`, `postgres://...`), `PORT` (3000), `RUST_LOG`.

## Testes

```powershell
cargo test --workspace --all-features
```

A suíte de contrato roda sempre em memória e SQLite. Para incluir o Postgres, defina
`TEST_POSTGRES_URL` (ex.: `postgres://postgres:postgres@localhost:5432/postgres`); cada teste cria
seu próprio banco.

No Windows sem C++ Build Tools/Windows SDK, compile no Docker:

```powershell
docker run --rm -v "${PWD}:/work" -w /work rust:1-slim cargo test --workspace --all-features
```

## Migração de dados entre bancos

```powershell
cargo run -p data-migrator -- copy sqlite://template.db postgres://postgres:postgres@localhost/app
```

Exige destino vazio, aplica as migrations, copia e verifica contagem + checksum por tabela.

## API

Todas as rotas `/api/*` exigem `X-Tenant-Id: <guid>`. Erros seguem Problem Details.

| Método | Rota | |
|---|---|---|
| POST | `/api/auth/register` | `{ email, name, password }` → 201 |
| POST | `/api/auth/verify-email` | `{ email, token }` |
| POST | `/api/auth/login` | `{ email, password }` → `{ userId }` |
| POST | `/api/auth/forgot-password` | `{ email }` → sempre 202 |
| POST | `/api/auth/reset-password` | `{ email, token, newPassword }` |
| GET | `/api/users?page&pageSize&search&status` | lista paginada |
| GET | `/api/users/{id}` | detalhe com papéis |
| PUT | `/api/users/{id}/name` | `{ name }` |
| POST | `/api/users/{id}/change-password` | `{ currentPassword, newPassword }` |
| POST | `/api/users/{id}/deactivate` · `/reactivate` | |
| POST/DELETE | `/api/users/{id}/roles/{roleId}` | atribuir / revogar papel |
| GET/POST | `/api/roles` | `{ name, description }` |

## Criando um novo módulo

1. Copie os crates `users-*` como base (`<nome>-domain`, `-application`, `-infra`, `-http`).
2. Domínio e aplicação **sem** dependência de infraestrutura; ports como traits na aplicação.
3. Tenant explícito em todo port; gravação de agregado + outbox na mesma transação.
4. Tabelas prefixadas com o nome do módulo; migrations para cada banco em `migrations/<banco>`.
5. Inclua o crate nos testes de arquitetura (`crates/app/tests/architecture.rs`) e na suíte de contrato.
