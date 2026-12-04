//! Adapters secundários do contexto Usuários.
//!
//! Todo armazenamento implementa o MESMO conjunto de ports ([`Store`]) e passa pela MESMA
//! suíte de contrato (`tests/contract.rs`). É isso que torna o banco trocável.

use std::sync::Arc;

use async_trait::async_trait;
use users_application::ports::{Inbox, OutboxStore, RepoResult, RoleRepository, UserQueries, UserRepository};

pub mod memory;
pub mod migration;
pub mod snapshot;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub mod sql;
pub mod system;

pub use snapshot::{Snapshot, TableDigest};

/// Exportação/importação no formato canônico (ADR-08: migração entre bancos).
#[async_trait]
pub trait SnapshotStore: Send + Sync {
    /// Cria/atualiza o schema (migrations do próprio provedor).
    async fn migrate(&self) -> RepoResult<()>;
    async fn export(&self) -> RepoResult<Snapshot>;
    async fn import(&self, snapshot: &Snapshot) -> RepoResult<()>;
}

/// Tudo que um provedor de armazenamento precisa oferecer.
pub trait Store: UserRepository + RoleRepository + UserQueries + OutboxStore + Inbox + SnapshotStore {}
impl<T> Store for T where T: UserRepository + RoleRepository + UserQueries + OutboxStore + Inbox + SnapshotStore {}

/// Ajustes do pool de conexões.
#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    /// Máximo de conexões abertas por este módulo. Cada conexão do Postgres custa alguns MB
    /// de RAM no servidor do banco: numa VM pequena (1 GB), poucas bastam. Padrão: 5.
    pub max_connections: u32,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self { max_connections: 5 }
    }
}

/// Abre o armazenamento pela URL, com o pool padrão. Ver [`open_with`].
pub async fn open(url: &str) -> Result<Arc<dyn Store>, String> {
    open_with(url, PoolConfig::default()).await
}

/// Abre o armazenamento pela URL. ÚNICO ponto que conhece os drivers.
///
/// - `memory:` — em memória (testes, protótipos)
/// - `sqlite://arquivo.db` — feature `sqlite`
/// - `postgres://usuario:senha@host/banco` — feature `postgres`
pub async fn open_with(url: &str, pool: PoolConfig) -> Result<Arc<dyn Store>, String> {
    if url.starts_with("memory:") {
        return Ok(Arc::new(memory::MemoryStore::default()));
    }
    #[cfg(feature = "sqlite")]
    if url.starts_with("sqlite:") {
        return Ok(Arc::new(sql::SqliteStore::connect(url, pool).await?));
    }
    #[cfg(feature = "postgres")]
    if url.starts_with("postgres:") || url.starts_with("postgresql:") {
        return Ok(Arc::new(sql::PgStore::connect(url, pool).await?));
    }
    Err(format!("provedor não suportado (ou feature não habilitada) para a URL: {}", redact(url)))
}

/// Nunca escreve a senha da connection string em log ou erro.
fn redact(url: &str) -> String {
    match (url.find("://"), url.rfind('@')) {
        (Some(scheme), Some(at)) if at > scheme => format!("{}://***{}", &url[..scheme], &url[at..]),
        _ => url.to_string(),
    }
}
