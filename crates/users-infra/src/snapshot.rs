//! Formato CANÔNICO para migração entre bancos (ADR-08) e verificação por checksum.
//!
//! Exporta-se do provedor A, importa-se no provedor B, e compara-se contagem + checksum
//! de cada tabela. O checksum é de MULTICONJUNTO (soma dos hashes de cada linha), então
//! não depende da ordem em que cada banco devolve as linhas.

use kernel::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use users_application::ports::OutboxMessage;
use users_domain::{RoleState, UserState};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxRow {
    pub message_id: Uuid,
    pub consumer: String,
    pub processed_at: Timestamp,
}

/// Todos os dados do contexto. `users[*].tokens` inclui os tokens já usados (histórico).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub format_version: u32,
    pub roles: Vec<RoleState>,
    pub users: Vec<UserState>,
    pub outbox: Vec<OutboxMessage>,
    pub inbox: Vec<InboxRow>,
}

impl Snapshot {
    pub const FORMAT_VERSION: u32 = 1;

    pub fn is_empty(&self) -> bool {
        self.roles.is_empty() && self.users.is_empty() && self.outbox.is_empty() && self.inbox.is_empty()
    }

    /// Contagem + checksum por tabela.
    pub fn digest(&self) -> Vec<TableDigest> {
        let users_only = self.users.iter().map(|u| UserState { roles: vec![], tokens: vec![], ..u.clone() });
        let user_roles = self.users.iter().flat_map(|u| u.roles.iter().map(move |r| (u.id, r)));
        let user_tokens = self.users.iter().flat_map(|u| u.tokens.iter().map(move |t| (u.id, t)));
        vec![
            table("users_role", self.roles.iter()),
            table("users_user", users_only),
            table("users_user_role", user_roles),
            table("users_user_token", user_tokens),
            table("infra_outbox", self.outbox.iter()),
            table("infra_inbox", self.inbox.iter()),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableDigest {
    pub table: &'static str,
    pub rows: u64,
    pub checksum: u64,
}

fn table<T: Serialize>(name: &'static str, rows: impl Iterator<Item = T>) -> TableDigest {
    let (mut count, mut checksum) = (0u64, 0u64);
    for row in rows {
        let json = serde_json::to_vec(&row).expect("linha serializável");
        let hash = Sha256::digest(&json);
        checksum = checksum.wrapping_add(u64::from_le_bytes(hash[..8].try_into().expect("8 bytes")));
        count += 1;
    }
    TableDigest { table: name, rows: count, checksum }
}
