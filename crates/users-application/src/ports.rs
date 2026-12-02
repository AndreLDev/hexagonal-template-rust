//! PORTS de saída: definidos pelo núcleo, implementados pelos adapters (`users-infra`).
//!
//! Decisões:
//! - Tenant é parâmetro explícito em toda operação (ADR-10).
//! - `save` grava agregado + mensagens do outbox na MESMA transação (ADR-09), com
//!   concorrência otimista pela versão. Uma transação = um agregado (regra do DDD), então
//!   o port não precisa expor o objeto de transação do driver.
//! - Erros de armazenamento são neutros ([`RepoError`]); o detalhe do driver vai para o log.

use async_trait::async_trait;
use kernel::{AppError, Paged, TenantId, Timestamp};
use serde::{Deserialize, Serialize};
use users_domain::{Email, PasswordHash, Role, RoleId, User, UserId};
use uuid::Uuid;

use crate::dto::{RoleDto, UserDto, UserListFilter, UserSummaryDto};

#[derive(Debug, thiserror::Error)]
pub enum RepoError {
    #[error("conflito de concorrência: o registro foi alterado por outra operação")]
    Conflict,
    #[error("registro duplicado")]
    Duplicate,
    #[error("falha de armazenamento: {0}")]
    Storage(String),
}

impl From<RepoError> for AppError {
    fn from(err: RepoError) -> Self {
        match err {
            RepoError::Conflict => AppError::conflict(
                "concurrency_conflict",
                "O registro foi alterado por outra operação. Recarregue e tente novamente.",
            ),
            RepoError::Duplicate => AppError::conflict("duplicate", "Registro duplicado."),
            RepoError::Storage(detail) => {
                // O detalhe (driver, conexão) fica no log; a resposta é genérica.
                tracing::error!(%detail, "falha de armazenamento");
                AppError::internal("storage", "Erro interno de armazenamento.")
            }
        }
    }
}

pub type RepoResult<T> = Result<T, RepoError>;

/// Mensagem persistida no outbox (mesma transação do agregado).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxMessage {
    pub id: Uuid,
    pub tenant_id: TenantId,
    pub event_type: String,
    pub payload: String,
    pub occurred_at: Timestamp,
    pub processed_at: Option<Timestamp>,
    pub attempts: i32,
    pub last_error: Option<String>,
}

// ---------- Escrita (agregados completos) ----------

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn get(&self, tenant: TenantId, id: UserId) -> RepoResult<Option<User>>;
    async fn get_by_email(&self, tenant: TenantId, email: &Email) -> RepoResult<Option<User>>;
    async fn email_exists(&self, tenant: TenantId, email: &Email) -> RepoResult<bool>;
    /// Insere (versão 0) ou atualiza (versão esperada) + grava o outbox, atomicamente.
    async fn save(&self, user: &mut User, outbox: Vec<OutboxMessage>) -> RepoResult<()>;
}

#[async_trait]
pub trait RoleRepository: Send + Sync {
    async fn get(&self, tenant: TenantId, id: RoleId) -> RepoResult<Option<Role>>;
    async fn name_exists(&self, tenant: TenantId, normalized_name: &str) -> RepoResult<bool>;
    async fn insert(&self, role: &mut Role) -> RepoResult<()>;
}

// ---------- Leitura (CQRS) ----------

#[async_trait]
pub trait UserQueries: Send + Sync {
    async fn get_user(&self, tenant: TenantId, id: Uuid) -> RepoResult<Option<UserDto>>;
    async fn list_users(&self, tenant: TenantId, filter: &UserListFilter) -> RepoResult<Paged<UserSummaryDto>>;
    async fn list_roles(&self, tenant: TenantId) -> RepoResult<Vec<RoleDto>>;
}

// ---------- Mensageria ----------

#[async_trait]
pub trait OutboxStore: Send + Sync {
    async fn fetch_pending(&self, limit: u32, max_attempts: i32) -> RepoResult<Vec<OutboxMessage>>;
    async fn mark_processed(&self, id: Uuid, at: Timestamp) -> RepoResult<()>;
    async fn mark_failed(&self, id: Uuid, error: &str) -> RepoResult<()>;
}

/// Idempotência de consumidores (at-least-once → efeito exatamente uma vez).
#[async_trait]
pub trait Inbox: Send + Sync {
    async fn is_processed(&self, message_id: Uuid, consumer: &str) -> RepoResult<bool>;
    /// Registra o processamento (idempotente: registrar de novo não é erro).
    async fn mark_processed(&self, message_id: Uuid, consumer: &str, at: Timestamp) -> RepoResult<()>;
}

// ---------- Serviços técnicos ----------

/// Algoritmo de hash é detalhe de infraestrutura (PBKDF2 hoje, Argon2 amanhã).
pub trait PasswordHasher: Send + Sync {
    fn hash(&self, password: &str) -> PasswordHash;
    fn verify(&self, password: &str, hash: &PasswordHash) -> bool;
}

/// Tokens aleatórios criptograficamente seguros (verificação, reset).
pub trait TokenGenerator: Send + Sync {
    fn generate(&self) -> String;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailMessage {
    pub to: String,
    pub subject: String,
    pub body: String,
}

/// SMTP, SES, SendGrid ou log (dev): adapters intercambiáveis.
#[async_trait]
pub trait EmailSender: Send + Sync {
    async fn send(&self, message: EmailMessage) -> Result<(), String>;
}
