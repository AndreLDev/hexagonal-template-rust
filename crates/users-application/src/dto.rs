//! DTOs do lado de LEITURA (CQRS) e entradas dos commands.

use kernel::Timestamp;
use serde::{Deserialize, Serialize};
use users_domain::UserStatus;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserDto {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub status: String,
    pub created_at: Timestamp,
    pub email_verified_at: Option<Timestamp>,
    pub last_login_at: Option<Timestamp>,
    pub locked_until: Option<Timestamp>,
    pub deactivated_at: Option<Timestamp>,
    pub roles: Vec<String>,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserSummaryDto {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub status: String,
    pub created_at: Timestamp,
    pub last_login_at: Option<Timestamp>,
    /// Nomes dos papéis, em ordem alfabética.
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleDto {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserListFilter {
    pub page: u32,
    pub page_size: u32,
    pub search: Option<String>,
    pub status: Option<UserStatus>,
}

impl UserListFilter {
    pub const MAX_PAGE_SIZE: u32 = 100;

    pub fn normalized(mut self) -> Self {
        self.page = self.page.max(1);
        self.page_size = if self.page_size == 0 { 20 } else { self.page_size.min(Self::MAX_PAGE_SIZE) };
        self.search = self.search.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
        self
    }

    pub fn offset(&self) -> u64 {
        u64::from(self.page - 1) * u64::from(self.page_size)
    }
}
