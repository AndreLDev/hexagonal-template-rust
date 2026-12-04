//! Camada de aplicação do contexto **Usuários**.
//!
//! - [`ports`]: o que o núcleo PRECISA do mundo externo (repositórios, queries, hasher,
//!   e-mail, outbox...). Implementado em `users-infra`.
//! - [`service`]: casos de uso (commands e queries). Adapters primários (HTTP, CLI, fila)
//!   só falam com isto.
//! - [`events`]: eventos de integração (published language) e o mapeamento a partir
//!   dos eventos de domínio.
//! - [`outbox`]: despacho assíncrono e idempotente das mensagens do outbox.

pub mod authz;
pub mod dto;
pub mod events;
pub mod outbox;
pub mod ports;
pub mod service;

pub use authz::Requester;
pub use service::{Commands, UsersService};
