# Template Rust — Arquitetura Hexagonal

[English](README.md) | **Português**

[![CI](https://github.com/AndreLDev/hexagonal-template-rust/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/AndreLDev/hexagonal-template-rust/actions/workflows/ci.yml)

Template de referência em **Rust (edition 2024)** seguindo Explicit Architecture (DDD + Hexagonal +
Onion + Clean + CQRS), inspirado no [pharos-rs](https://github.com/lisboaigor/pharos-rs).
Domínio de exemplo: **Usuários** — cadastro, verificação de e-mail, login com bloqueio por
tentativas, troca/reset de senha, papéis, autorização e multi-tenant.

Banco agnóstico via **sqlx**: **PostgreSQL, SQLite e memória**, com a mesma suíte de contrato para
todos e uma ferramenta de migração de dados entre bancos verificada por checksum. O binário só leva
os drivers habilitados por feature.

**Pronto para produção desde o início:** autorização nos casos de uso, revogação de sessões, limite
de requisições, cabeçalhos de segurança, usuário do banco com privilégio mínimo, `docker compose`
endurecido (Caddy + HTTPS, backups criptografados) e um CI que fixa as actions, audita dependências e
publica imagens. Tudo isso veio de levar para produção um projeto feito a partir deste template; veja
[O que a produção ensinou](#o-que-a-produção-ensinou).

Decisões de arquitetura: [docs/ARCHITECTURE.pt-BR.md](docs/ARCHITECTURE.pt-BR.md). Deploy e backups:
[docs/OPERATIONS.pt-BR.md](docs/OPERATIONS.pt-BR.md).
Existe uma implementação equivalente em C#, [hexagonal-template-csharp](https://github.com/AndreLDev/hexagonal-template-csharp),
com o mesmo schema e o mesmo formato de hash de senha.

## Estrutura

```
crates/kernel             shared kernel: AppError, TenantId, Clock, IdGenerator, nomes de papéis (sem I/O)
crates/users-domain       User, Role, Email, política de senha, tokens, regra de sessão (sem I/O, sem async)
crates/users-application  casos de uso + autorização (Requester) + ports (traits) + outbox
crates/users-infra        adapters: memória, sqlx (Postgres/SQLite), PBKDF2, e-mail, snapshot
crates/users-http         adapter HTTP (axum): traduz HTTP <-> casos de uso e emite o JWT
crates/web-common         peças HTTP comuns: JWT, tenant, Problem Details, limite de requisições, cabeçalhos
crates/app                composition root: montagem, comando `migrate`, endurecimento do banco, sessões
tools/data-migrator       copia dados entre bancos e verifica
tools/dev/check.sh        fmt + clippy + build por banco + todos os testes, dentro do Docker
deploy/                   Caddyfile e o contêiner de backup criptografado
```

## Rodando

```powershell
cargo run -p app
```

SQLite por padrão (`sqlite://template.db`); na subida aplica as migrations, cria o papel `admin` e,
com `ADMIN_EMAIL`/`ADMIN_PASSWORD`, o primeiro administrador. Para Postgres:

```powershell
$env:DATABASE_URL="postgres://postgres:postgres@localhost/app"; cargo run -p app --no-default-features --features postgres
```

Variáveis principais (todas no [`.env.example`](.env.example)): `DATABASE_URL`, `PORT` (8080),
`JWT_SECRET`, `ADMIN_EMAIL`/`ADMIN_PASSWORD`, `OPEN_REGISTRATION` (true), `DB_MAX_CONNECTIONS` (5),
`RUST_LOG`. Em produção: `template-api migrate` prepara o banco e sai, e o servidor roda com
`SETUP_ON_START=false` (é o que o `docker-compose.yml` faz).

## Testes

```powershell
cargo test --workspace --all-features
```

A suíte de contrato roda sempre em memória e SQLite. Para incluir o Postgres, defina
`TEST_POSTGRES_URL` (ex.: `postgres://postgres:postgres@localhost:5432/postgres`); cada teste cria
o próprio banco.

No Windows sem o C++ Build Tools / Windows SDK, rode tudo no Docker (Git Bash):

```bash
bash tools/dev/check.sh
```

## Deploy

Uma VM com `docker compose`: Postgres, a API, Caddy (HTTPS automático) e backups diários
criptografados. O CI publica as imagens no GHCR, então o servidor nunca compila:

```bash
cp .env.example .env   # e preencha
docker compose pull && docker compose up -d
```

Passo a passo, backups e restauração: [docs/OPERATIONS.pt-BR.md](docs/OPERATIONS.pt-BR.md).

## Migração de dados entre bancos

```powershell
cargo run -p data-migrator -- copy sqlite://template.db postgres://postgres:postgres@localhost/app
```

Exige destino vazio, aplica as migrations, copia tudo e confere contagem + checksum por tabela.

## API

`X-Tenant-Id: <guid>` escolhe o tenant; sem ele, vale o tenant padrão da instalação
(`DEFAULT_TENANT_ID`). Rotas autenticadas recebem `Authorization: Bearer <token>`. Erros seguem
Problem Details.

| Método | Rota | Quem | |
|---|---|---|---|
| POST | `/api/auth/register` | qualquer um (se `OPEN_REGISTRATION`) | `{ email, name, password }` → 201 |
| POST | `/api/auth/verify-email` | qualquer um | `{ email, token }` |
| POST | `/api/auth/login` | qualquer um | `{ email, password }` → `{ token, expiresAt, user }` |
| GET | `/api/auth/me` | logado | os próprios dados |
| POST | `/api/auth/change-password` | logado | `{ currentPassword, newPassword }`; encerra as outras sessões |
| POST | `/api/auth/forgot-password` | qualquer um | `{ email }` → sempre 202 |
| POST | `/api/auth/reset-password` | qualquer um | `{ email, token, newPassword }` |
| GET | `/api/users?page&pageSize&search&status` | admin | lista paginada com papéis |
| GET | `/api/users/{id}` | o próprio ou admin | detalhes com papéis |
| PUT | `/api/users/{id}/name` | o próprio ou admin | `{ name }` |
| POST | `/api/users/{id}/deactivate` · `/reactivate` | admin | desativar encerra as sessões |
| POST/DELETE | `/api/users/{id}/roles/{roleId}` | admin | atribuir / revogar papel |
| GET/POST | `/api/roles` | admin | `{ name, description }` |
| POST | `/api/admin/users` | admin | `{ email, name, password, role }`: conta já verificada |
| GET | `/health` | qualquer um | `{ "status": "ok" }` |

## Criando um novo módulo

1. Copie os crates `users-*` como ponto de partida (`<nome>-domain`, `-application`, `-infra`, `-http`).
2. Domínio e aplicação **sem** dependências de infraestrutura; ports são traits na aplicação.
3. **Autorização no caso de uso:** a primeira linha de cada caso de uso protegido confere quem pede
   (`by.require_admin()?` e afins). O adapter HTTP só monta o requester a partir do JWT. Nomes de
   papéis que o código usa para decidir vão em `kernel::roles`.
4. Passe o tenant explicitamente a todo port; grave o agregado e as mensagens do outbox na mesma transação.
5. Prefixe as tabelas com o nome do módulo; crie migrations para cada banco em `migrations/<banco>`.
   Tabelas de histórico (livros-razão, auditoria) entram em `APPEND_ONLY` no `crates/app/src/hardening.rs`.
6. Declare as rotas sensíveis numa `route_policy` (login, escritas públicas, links com segredo) e
   encadeie no `crates/app/src/main.rs`.
7. Inclua os crates nos testes de arquitetura (`crates/app/tests/architecture.rs`) e os cenários
   (inclusive de permissão) na suíte de contrato.

## O que a produção ensinou

Um projeto real (site e painel de uma loja) foi feito a partir deste template e posto em produção.
O que ele precisou e o template não tinha agora está aqui:

| Lição | Onde ficou |
|---|---|
| Nenhuma rota pode ficar aberta por esquecimento: autorização é do caso de uso, coberta por teste de contrato | `users-application/src/authz.rs`, cenário `so_o_admin_gerencia_usuarios_e_papeis` |
| JWT sozinho não se revoga: trocar senha, desativar ou perder papel tem que derrubar sessões abertas | `sessions_valid_after` + `SessionGuard` (cache de 30 s) |
| Login e formulários públicos sofrem força bruta | limite por IP (IPv6 por /64), `Retry-After`, `RoutePolicy` por adapter |
| Uma falha na API não pode apagar o banco nem reescrever o histórico | comando `migrate` com o dono; API com usuário de privilégio mínimo (`hardening.rs`) |
| Segredos vazam em log | corpo de e-mail só em desenvolvimento; links com segredo mascarados |
| O build quebra quando só uma feature de banco está ligada | CI compila `sqlite` e `postgres` separados |
| Cadeia de suprimentos | actions fixadas por SHA, Dependabot agrupado, `cargo audit` no CI |
| VMs pequenas (1 GB) | tamanho do pool por `DB_MAX_CONNECTIONS`, imagens montadas pelo CI (amd64 + arm64), nada compila no servidor |
| Backups que ninguém lê se o servidor vazar | `pg_dump` diário criptografado com `age` (chave pública no servidor) |
