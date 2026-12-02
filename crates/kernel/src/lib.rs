//! Shared Kernel: o mínimo que todos os bounded contexts compartilham.
//!
//! Regra: nada de banco, HTTP ou serialização de transporte aqui. Só tipos e contratos.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Instante sempre em UTC. Adapters normalizam para microssegundos (ver [`truncate_micros`]).
pub type Timestamp = DateTime<Utc>;

/// Trunca para microssegundos: Postgres guarda µs, SQL Server 100ns, SQLite texto.
/// Normalizando, o mesmo dado tem o mesmo valor em qualquer banco (requisito da migração
/// sem perdas, ADR-06/08).
pub fn truncate_micros(t: Timestamp) -> Timestamp {
    DateTime::from_timestamp_micros(t.timestamp_micros()).expect("timestamp dentro do intervalo")
}

// ---------- Erros classificados (ADR-11) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Validation,
    NotFound,
    Conflict,
    Internal,
}

/// Erro de negócio/aplicação. Nunca carrega detalhes de infraestrutura
/// (string de conexão, mensagem do driver): isso fica no log, não na resposta.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct AppError {
    pub kind: ErrorKind,
    pub code: &'static str,
    pub message: String,
}

impl AppError {
    pub fn new(kind: ErrorKind, code: &'static str, message: impl Into<String>) -> Self {
        Self { kind, code, message: message.into() }
    }
    pub fn validation(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Validation, code, message)
    }
    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, code, message)
    }
    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Conflict, code, message)
    }
    pub fn internal(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, code, message)
    }
}

pub type AppResult<T> = Result<T, AppError>;

// ---------- Identificadores ----------

/// Cria um ID fortemente tipado sobre UUID. IDs são gerados pela APLICAÇÃO (UUID v7),
/// nunca pelo banco: os dados migram 1:1 entre bancos.
#[macro_export]
macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub uuid::Uuid);

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

/// Tenant dono do dado. Passado EXPLICITAMENTE para todo port (ADR-10): não existe
/// "tenant ambiente" escondido; esquecer o tenant vira erro de compilação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TenantId(pub Uuid);

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

// ---------- Ports técnicos comuns ----------

/// Relógio como port: testes controlam o tempo.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}

/// Gerador de IDs como port (produção: UUID v7).
pub trait IdGenerator: Send + Sync {
    fn new_id(&self) -> Uuid;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Paged<T> {
    pub items: Vec<T>,
    pub page: u32,
    pub page_size: u32,
    pub total: u64,
}
