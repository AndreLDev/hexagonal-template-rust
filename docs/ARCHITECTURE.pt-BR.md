# Arquitetura de referência — Hexagonal / Explicit Architecture

[English](ARCHITECTURE.md) | **Português**

Este documento é compartilhado pelos **dois templates equivalentes** (C# e Rust, repositórios separados), com as mesmas
decisões, o mesmo domínio de exemplo (**Usuários**), o mesmo schema de banco e a mesma API HTTP.
Base conceitual: *Explicit Architecture* (Herberto Graça) — DDD + Hexagonal (Ports & Adapters)
+ Onion + Clean + CQRS — e as boas ideias do [pharos-rs](https://github.com/lisboaigor/pharos-rs)
(suíte de contrato, outbox/inbox, erros classificados, concorrência otimista).

```
                 ┌──────────────── Adapters primários (driving) ───────────────┐
                 │   HTTP API          Consumidor do outbox           CLI       │
                 └───────┬──────────────────────┬──────────────────────┬───────┘
                         ▼                      ▼                      ▼
        ┌──────────────────────── Núcleo da aplicação ─────────────────────────┐
        │  Application: casos de uso (commands / queries)  +  PORTS            │
        │  ┌────────────────────────────────────────────────────────────────┐  │
        │  │ Domain: User, Role, Email, política de senha, tokens, eventos   │  │
        │  └────────────────────────────────────────────────────────────────┘  │
        └───────┬──────────────────────┬──────────────────────┬────────────────┘
                ▼                      ▼                      ▼
        ┌───────────────────── Adapters secundários (driven) ──────────────────┐
        │ Postgres · SQL Server · SQLite · Memória   Hash de senha   E-mail     │
        │ Outbox/Inbox                                Relógio · IDs · Tokens    │
        └──────────────────────────────────────────────────────────────────────┘
   Composition root (Template.Api / crate app) é o ÚNICO lugar que conhece todos os lados.
```

## Regra de dependência

`Domain ← Application ← Adapters ← Composition root`. Setas sempre para dentro.
O domínio não conhece banco, HTTP, serialização, ORM nem algoritmo de hash.
A regra é **garantida pelo compilador** (um projeto/crate por camada) e por **testes de arquitetura**.

## O domínio de exemplo: Usuários

| Elemento | Tipo DDD | Regras |
|---|---|---|
| `User` | Agregado | Cadastro pendente → verificação de e-mail → ativo. Login com **bloqueio de 15 min após 5 falhas**. Troca de senha exige a atual e uma nova diferente. Reset por código de uso único (1 h) que invalida pedidos anteriores e desbloqueia. Desativar/reativar (volta ao estado anterior). |
| `Role` | Agregado | Nome normalizado (minúsculas, `a-z0-9-_`), único por tenant. |
| `UserRole` | Entidade filha de `User` | Papel não pode ser atribuído duas vezes nem vir de outro tenant. |
| `UserToken` | Entidade filha de `User` | Guardado como **SHA-256** (nunca em claro); expira; uso único. |
| `Email` | Value object | Normalizado (trim + minúsculas), validado, único por tenant. |
| `PasswordPolicy` | Regra de domínio | ≥ 8 caracteres, maiúscula, minúscula e número. |
| `PasswordHash` | Value object | Produzido pelo port `PasswordHasher` (PBKDF2-SHA256, 600k iterações, **mesmo formato nos dois templates**). |

Regras de segurança na aplicação: login e "esqueci a senha" **não revelam se o e-mail existe**
(mesma mensagem, mesmo tempo de resposta); bloqueado não confere senha; tentativas falhas são gravadas.

Fluxo assíncrono: `UserRegistered` / `PasswordResetRequested` (eventos de domínio) → evento de
integração gravado no **outbox na mesma transação** → despachante entrega ao handler de e-mail,
**idempotente via inbox**.

## Decisões (ADRs resumidos)

| # | Decisão | C# | Rust |
|---|---------|----|------|
| 01 | **Monólito modular**: cada bounded context é um módulo com `Domain`, `Application`, `Infrastructure`, `IntegrationEvents`. Contextos só se falam por eventos de integração. | `src/Modules/Users` + `IModule` | `crates/users-*` |
| 02 | **Shared Kernel mínimo**: IDs, `TenantId`, `Result/Error`, base de agregado. | `Template.SharedKernel` | `kernel` |
| 03 | **CQRS**: commands passam pelo agregado via repositório; queries usam **port de leitura próprio** que devolve DTOs. | `IUserQueries` | `UserQueries` |
| 04 | **Dispatcher próprio**, sem MediatR/AutoMapper (licença comercial desde 2025). Mapeamento manual. | `IDispatcher` | `UsersService` |
| 05 | **Ports explícitos** para tudo que é externo: repositórios, queries, unit of work, outbox, inbox, hash de senha, gerador de tokens, e-mail, relógio, IDs. | `Application.Abstractions` + `Users.Application/Ports.cs` | `users-application/src/ports.rs` + `kernel` |
| 06 | **Persistência agnóstica**: IDs **UUID v7 gerados pela aplicação**; datas em UTC truncadas em **µs**; enums como texto; sem lógica no banco; concorrência por coluna `version`; recurso específico de banco (códigos de erro de unicidade, tipos) só dentro do adapter. | EF Core, mapeamento Fluent no adapter, 1 adapter → 3 provedores | `sqlx`, SQL portável escrito uma vez (macro) para Postgres e SQLite + adapter em memória |
| 07 | **Migrations por provedor**. | `src/Migrations/Template.Migrations.{Sqlite,Postgres,SqlServer}` | `users-infra/migrations/{sqlite,postgres}` |
| 08 | **Migração de dados sem perda**: copia origem → destino vazio e verifica **contagem + checksum de multiconjunto** por tabela (independe da ordem). | `tools/Template.DataMigrator` | `tools/data-migrator` (formato canônico `Snapshot`) |
| 09 | **Outbox transacional + Inbox idempotente**. | `OutboxMessage`/`InboxMessage` + `EfUnitOfWork` | `UserRepository::save(user, outbox)` + `Inbox` |
| 10 | **Multi-tenant desde o início**. | `ITenantContext` + filtro global do EF | `TenantId` explícito em todo port |
| 11 | **Erros classificados** (Validation, NotFound, Conflict, Internal); erro de driver nunca vaza. | `Result<T>` + ProblemDetails | `AppError` + Problem Details |
| 12 | **Escolha por custo**: banco por configuração (C#) e por feature de compilação + URL (Rust — o binário só leva o driver usado). | `Database:Provider` | `--features postgres` + `DATABASE_URL` |
| 13 | **Testes em 4 níveis**: domínio puro; aplicação real sobre cada banco (**suíte de contrato**: os mesmos testes rodam em todos os provedores); arquitetura; migração entre bancos. | xUnit v3 + NetArchTest + Testcontainers | `cargo test` + suíte genérica por macro |
| 14 | **Autorização nos casos de uso**, nunca só no HTTP: cada caso de uso protegido confere quem pede na primeira linha; o adapter HTTP só o monta a partir do JWT. As permissões são cobertas pela suíte de contrato. | `Requester` + `IRequesterContext` (`Application.Abstractions/Authorization.cs`) | `users-application/src/authz.rs` (`Requester`) |
| 15 | **Sessões revogáveis**: trocar a senha, desativar a conta ou perder um papel grava `sessions_valid_after`; toda requisição autenticada confere (com cache curto) e usa os papéis **atuais** do usuário, não os do token. | `User.SessionsValidAfter` + `SessionRolesQuery` no `OnTokenValidated` do JwtBearer (`Template.Api/Security.cs`) | `SessionGuard` (`web-common`) + `app/src/session.rs` |
| 16 | **Proteção na borda**: limite de requisições por IP (mais apertado em login e escritas públicas; IPv6 por /64), tempo máximo, limite de corpo, cabeçalhos de segurança; cada adapter declara as próprias rotas sensíveis (`RoutePolicy`). | `RateLimiter` do ASP.NET por origem + `RequestTimeouts` + limite do Kestrel (`Template.Api/Security.cs`) | `web-common/src/security.rs` |
| 17 | **Usuário do banco com privilégio mínimo**: um comando `migrate` usa o dono do banco (migrations, criar o usuário da aplicação) e sai; o servidor só tem um usuário que não apaga/altera tabelas, não faz `TRUNCATE` nem reescreve tabelas de histórico. | `Template.Api migrate` + `PostgresHardening.cs` + `docker-compose.yml` | `app/src/hardening.rs` + `docker-compose.yml` |
| 18 | **Deploy faz parte do template**: compose endurecido (rede interna para o banco, contêineres só leitura, rotação de logs), Caddy com HTTPS, backups criptografados (`age`), imagens montadas pelo CI (amd64 + arm64) e publicadas no GHCR; actions fixadas por SHA, Dependabot agrupado, auditoria de dependências. | `Dockerfile`, `docker-compose.yml`, `deploy/`, `.github/` | `Dockerfile`, `docker-compose.yml`, `deploy/`, `.github/` |

## Por que EF Core no C# (e como ele não fura a arquitetura)

EF Core resolve Unit of Work, change tracking, concorrência otimista, migrations e **três provedores
com o mesmo mapeamento**. Para não ferir a arquitetura hexagonal:

- EF fica **só na Infrastructure** — Domain e Application não o referenciam (teste de arquitetura).
- Mapeamento 100% via `IEntityTypeConfiguration` (Fluent API); nenhum atributo no domínio.
- Repositórios continuam sendo **ports**; `DbSet`/`DbContext` nunca chegam à aplicação.
- Repositórios, queries, hasher e mapeamentos são `internal`: o módulo só expõe `UsersModule`.
- A `EfUnitOfWork` despacha eventos de domínio, incrementa a versão do agregado **mesmo quando só uma
  entidade filha mudou** (ex.: papel atribuído) e traduz erro de unicidade de cada driver para
  `DuplicateKeyException`.

## Como o Rust resolve a transação sem expor o driver

Uma transação = um agregado (regra do DDD). Então o port de escrita recebe o agregado **e** as
mensagens do outbox: `save(&mut user, outbox)`. O adapter abre a transação, grava usuário, filhos e
outbox, confere a versão e confirma. A aplicação nunca vê `sqlx::Transaction`.

## Migração de dados entre bancos (ADR-08)

1. Aplicar as migrations do provedor destino (a ferramenta faz isso).
2. Exigir destino vazio (a ferramenta aborta se não estiver).
3. Copiar tudo, respeitando a ordem das chaves estrangeiras, ignorando filtros de tenant.
4. Verificar por tabela: contagem + checksum de multiconjunto.
5. Só trocar a configuração (cutover) se a verificação passar.

Como IDs são gerados pela aplicação e os tipos são portáveis, a cópia é 1:1 — sem remapear chaves,
sem perder precisão; as senhas continuam válidas no banco novo (os testes fazem login após migrar).
Próximo passo para migração **sem parada**: dual-write via outbox → backfill → verificação → cutover.

## Trade-offs conhecidos

- **Tokens no outbox**: o código de verificação/reset viaja no payload até o handler de e-mail, então
  fica gravado no outbox (o usuário guarda só o hash). Expira rápido; em produção, criptografe o payload
  ou expurgue mensagens processadas.
- **Outbox com várias instâncias**: o despachante atual assume uma instância. Com várias, use
  `SELECT ... FOR UPDATE SKIP LOCKED` (Postgres/SQL Server) ou um lock distribuído, dentro do adapter.
- **Autenticação**: o login emite um JWT (HS256, um segredo só), e a sessão é conferida a cada requisição
  com cache de 30 s, então uma revogação leva até 30 s para valer. Para SSO/OIDC, troque o adapter da borda.
- **Um DbContext para o monólito (C#)**: simples; ao extrair um módulo para serviço próprio, ele leva
  seu mapeamento (tabelas já são prefixadas por módulo: `users_*`, `infra_*`).
