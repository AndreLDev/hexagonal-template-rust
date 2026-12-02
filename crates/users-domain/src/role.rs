use kernel::{AppResult, TenantId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{RoleId, errors};

/// Estado persistível do papel (lido pelos adapters; só o domínio altera).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleState {
    pub id: RoleId,
    pub tenant_id: TenantId,
    pub name: String,
    pub description: Option<String>,
    pub created_at: Timestamp,
    pub version: i64,
}

/// Papel (ex.: admin, financeiro). Agregado próprio: o usuário só guarda o `RoleId`.
#[derive(Debug, Clone)]
pub struct Role {
    state: RoleState,
}

impl Role {
    pub const NAME_MAX_LENGTH: usize = 50;
    pub const DESCRIPTION_MAX_LENGTH: usize = 250;

    /// Nomes normalizados (minúsculas) para unicidade por tenant.
    pub fn normalize_name(raw: &str) -> AppResult<String> {
        let name = raw.trim().to_lowercase();
        if name.is_empty() {
            return Err(errors::role_name_required());
        }
        let valid_chars = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if name.len() > Self::NAME_MAX_LENGTH || !valid_chars {
            return Err(errors::role_name_invalid());
        }
        Ok(name)
    }

    pub fn create(
        id: RoleId,
        tenant_id: TenantId,
        name: &str,
        description: Option<&str>,
        now: Timestamp,
    ) -> AppResult<Self> {
        let name = Self::normalize_name(name)?;
        let description = description
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(|d| d.chars().take(Self::DESCRIPTION_MAX_LENGTH).collect());
        Ok(Self { state: RoleState { id, tenant_id, name, description, created_at: now, version: 0 } })
    }

    /// Reconstitui a partir do armazenamento (usado só por adapters).
    pub fn from_state(state: RoleState) -> Self {
        Self { state }
    }

    pub fn state(&self) -> &RoleState {
        &self.state
    }
    pub fn id(&self) -> RoleId {
        self.state.id
    }
    pub fn tenant_id(&self) -> TenantId {
        self.state.tenant_id
    }
    pub fn name(&self) -> &str {
        &self.state.name
    }

    /// Chamado pelo adapter após gravar com sucesso.
    pub fn mark_persisted(&mut self, version: i64) {
        self.state.version = version;
    }
}
