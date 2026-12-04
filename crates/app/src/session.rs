//! Adapter do port [`SessionGuard`]: confere no contexto Usuários se a sessão do token ainda
//! vale e quais são os papéis atuais. Um cache curto evita ir ao banco a cada requisição;
//! o preço é que uma revogação leva até [`TTL`] para valer.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kernel::{AppError, TenantId};
use users_application::UsersService;
use uuid::Uuid;
use web_common::SessionGuard;

/// Quanto tempo uma conferência fica guardada.
pub const TTL: Duration = Duration::from_secs(30);
/// Teto de entradas do cache (proteção de memória).
const MAX_ENTRIES: usize = 10_000;

/// (usuário, emissão do token) → (quando conferiu, papéis atuais ou `None` = sessão encerrada).
type Key = (Uuid, i64);
type Entry = (Instant, Option<Vec<String>>);

pub struct UsersSessionGuard {
    users: Arc<UsersService>,
    cache: Mutex<HashMap<Key, Entry>>,
}

impl UsersSessionGuard {
    pub fn new(users: Arc<UsersService>) -> Self {
        Self { users, cache: Mutex::new(HashMap::new()) }
    }

    fn cached(&self, key: &Key) -> Option<Option<Vec<String>>> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.get(key).filter(|(at, _)| at.elapsed() < TTL).map(|(_, roles)| roles.clone())
    }

    fn remember(&self, key: Key, roles: Option<Vec<String>>) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= MAX_ENTRIES {
            cache.retain(|_, (at, _)| at.elapsed() < TTL);
            if cache.len() >= MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (Instant::now(), roles));
    }
}

#[async_trait]
impl SessionGuard for UsersSessionGuard {
    async fn current_roles(
        &self,
        tenant: TenantId,
        user: Uuid,
        issued_at: i64,
    ) -> Result<Option<Vec<String>>, AppError> {
        // O tenant faz parte da conferência (o usuário só existe nele), mas é fixo por token.
        let key = (user, issued_at);
        if let Some(hit) = self.cached(&key) {
            return Ok(hit);
        }
        let roles = self.users.session_roles(tenant, user, issued_at).await?;
        self.remember(key, roles.clone());
        Ok(roles)
    }
}
