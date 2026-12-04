//! Adapter em memória: testes rápidos e protótipos. Passa na mesma suíte de contrato
//! que os bancos reais — inclusive concorrência otimista e unicidade.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use kernel::{Paged, TenantId, Timestamp};
use users_application::dto::{RoleDto, UserDto, UserListFilter, UserSummaryDto};
use users_application::ports::{
    Inbox, OutboxMessage, OutboxStore, RepoError, RepoResult, RoleRepository, UserQueries, UserRepository,
};
use users_domain::{Email, Role, RoleId, RoleState, User, UserId, UserState};
use uuid::Uuid;

use crate::SnapshotStore;
use crate::snapshot::{InboxRow, Snapshot};

#[derive(Default)]
struct State {
    users: HashMap<Uuid, UserState>,
    roles: HashMap<Uuid, RoleState>,
    outbox: Vec<OutboxMessage>,
    inbox: BTreeMap<(Uuid, String), Timestamp>,
}

#[derive(Default)]
pub struct MemoryStore {
    state: Mutex<State>,
}

impl MemoryStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("mutex envenenado")
    }
}

/// Como o banco faz: o agregado carregado só traz tokens ainda não usados.
fn to_aggregate(state: &UserState) -> User {
    let mut state = state.clone();
    state.tokens.retain(|t| t.used_at.is_none());
    User::from_state(state)
}

#[async_trait]
impl UserRepository for MemoryStore {
    async fn get(&self, tenant: TenantId, id: UserId) -> RepoResult<Option<User>> {
        Ok(self.lock().users.get(&id.0).filter(|u| u.tenant_id == tenant).map(to_aggregate))
    }

    async fn get_by_email(&self, tenant: TenantId, email: &Email) -> RepoResult<Option<User>> {
        Ok(self.lock().users.values().find(|u| u.tenant_id == tenant && u.email == *email).map(to_aggregate))
    }

    async fn email_exists(&self, tenant: TenantId, email: &Email) -> RepoResult<bool> {
        Ok(self.lock().users.values().any(|u| u.tenant_id == tenant && u.email == *email))
    }

    async fn save(&self, user: &mut User, outbox: Vec<OutboxMessage>) -> RepoResult<()> {
        let mut db = self.lock();
        let incoming = user.state();
        let new_version = incoming.version + 1;

        let mut tokens = match db.users.get(&incoming.id.0) {
            None if incoming.version == 0 => {
                let duplicate =
                    db.users.values().any(|u| u.tenant_id == incoming.tenant_id && u.email == incoming.email);
                if duplicate {
                    return Err(RepoError::Duplicate);
                }
                Vec::new()
            }
            Some(stored) if incoming.version > 0 && stored.version == incoming.version => stored.tokens.clone(),
            Some(_) if incoming.version == 0 => return Err(RepoError::Duplicate),
            _ => return Err(RepoError::Conflict),
        };

        // Upsert de tokens por id (os usados que não foram carregados continuam como histórico).
        for token in &incoming.tokens {
            match tokens.iter_mut().find(|t| t.id == token.id) {
                Some(existing) => *existing = token.clone(),
                None => tokens.push(token.clone()),
            }
        }

        let mut stored = incoming.clone();
        stored.tokens = tokens;
        stored.version = new_version;
        db.users.insert(stored.id.0, stored);
        db.outbox.extend(outbox);
        drop(db);

        user.mark_persisted(new_version);
        Ok(())
    }
}

#[async_trait]
impl RoleRepository for MemoryStore {
    async fn get(&self, tenant: TenantId, id: RoleId) -> RepoResult<Option<Role>> {
        Ok(self.lock().roles.get(&id.0).filter(|r| r.tenant_id == tenant).cloned().map(Role::from_state))
    }

    async fn name_exists(&self, tenant: TenantId, name: &str) -> RepoResult<bool> {
        Ok(self.lock().roles.values().any(|r| r.tenant_id == tenant && r.name == name))
    }

    async fn insert(&self, role: &mut Role) -> RepoResult<()> {
        let mut db = self.lock();
        let s = role.state();
        if db.roles.contains_key(&s.id.0) || db.roles.values().any(|r| r.tenant_id == s.tenant_id && r.name == s.name) {
            return Err(RepoError::Duplicate);
        }
        db.roles.insert(s.id.0, RoleState { version: 1, ..s.clone() });
        drop(db);
        role.mark_persisted(1);
        Ok(())
    }
}

#[async_trait]
impl UserQueries for MemoryStore {
    async fn get_user(&self, tenant: TenantId, id: Uuid) -> RepoResult<Option<UserDto>> {
        let db = self.lock();
        let Some(u) = db.users.get(&id).filter(|u| u.tenant_id == tenant) else { return Ok(None) };
        let mut roles: Vec<String> =
            u.roles.iter().filter_map(|r| db.roles.get(&r.role_id.0)).map(|r| r.name.clone()).collect();
        roles.sort();
        Ok(Some(UserDto {
            id: u.id.0,
            email: u.email.as_str().to_string(),
            name: u.name.clone(),
            status: u.status.as_str().to_string(),
            created_at: u.created_at,
            email_verified_at: u.email_verified_at,
            last_login_at: u.last_login_at,
            locked_until: u.locked_until,
            deactivated_at: u.deactivated_at,
            roles,
            version: u.version,
        }))
    }

    async fn list_users(&self, tenant: TenantId, filter: &UserListFilter) -> RepoResult<Paged<UserSummaryDto>> {
        let db = self.lock();
        let mut matches: Vec<&UserState> = db
            .users
            .values()
            .filter(|u| u.tenant_id == tenant)
            .filter(|u| filter.status.is_none_or(|s| u.status == s))
            .filter(|u| {
                filter
                    .search
                    .as_deref()
                    .is_none_or(|term| u.name.to_lowercase().contains(term) || u.email.as_str().contains(term))
            })
            .collect();
        matches.sort_by(|a, b| (&a.name, a.email.as_str()).cmp(&(&b.name, b.email.as_str())));
        let total = matches.len() as u64;
        let items = matches
            .into_iter()
            .skip(filter.offset() as usize)
            .take(filter.page_size as usize)
            .map(|u| UserSummaryDto {
                roles: {
                    let mut roles: Vec<String> =
                        u.roles.iter().filter_map(|r| db.roles.get(&r.role_id.0)).map(|r| r.name.clone()).collect();
                    roles.sort();
                    roles
                },
                id: u.id.0,
                email: u.email.as_str().to_string(),
                name: u.name.clone(),
                status: u.status.as_str().to_string(),
                created_at: u.created_at,
                last_login_at: u.last_login_at,
            })
            .collect();
        Ok(Paged { items, page: filter.page, page_size: filter.page_size, total })
    }

    async fn list_roles(&self, tenant: TenantId) -> RepoResult<Vec<RoleDto>> {
        let db = self.lock();
        let mut roles: Vec<RoleDto> = db
            .roles
            .values()
            .filter(|r| r.tenant_id == tenant)
            .map(|r| RoleDto { id: r.id.0, name: r.name.clone(), description: r.description.clone() })
            .collect();
        roles.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(roles)
    }
}

#[async_trait]
impl OutboxStore for MemoryStore {
    async fn fetch_pending(&self, limit: u32, max_attempts: i32) -> RepoResult<Vec<OutboxMessage>> {
        let db = self.lock();
        let mut pending: Vec<OutboxMessage> =
            db.outbox.iter().filter(|m| m.processed_at.is_none() && m.attempts < max_attempts).cloned().collect();
        pending.sort_by_key(|m| m.occurred_at);
        pending.truncate(limit as usize);
        Ok(pending)
    }

    async fn mark_processed(&self, id: Uuid, at: Timestamp) -> RepoResult<()> {
        if let Some(m) = self.lock().outbox.iter_mut().find(|m| m.id == id) {
            m.processed_at = Some(at);
            m.last_error = None;
        }
        Ok(())
    }

    async fn mark_failed(&self, id: Uuid, error: &str) -> RepoResult<()> {
        if let Some(m) = self.lock().outbox.iter_mut().find(|m| m.id == id) {
            m.attempts += 1;
            m.last_error = Some(error.chars().take(2000).collect());
        }
        Ok(())
    }
}

#[async_trait]
impl Inbox for MemoryStore {
    async fn is_processed(&self, message_id: Uuid, consumer: &str) -> RepoResult<bool> {
        Ok(self.lock().inbox.contains_key(&(message_id, consumer.to_string())))
    }

    async fn mark_processed(&self, message_id: Uuid, consumer: &str, at: Timestamp) -> RepoResult<()> {
        self.lock().inbox.entry((message_id, consumer.to_string())).or_insert(at);
        Ok(())
    }
}

#[async_trait]
impl SnapshotStore for MemoryStore {
    async fn migrate(&self) -> RepoResult<()> {
        Ok(())
    }

    async fn export(&self) -> RepoResult<Snapshot> {
        let db = self.lock();
        Ok(Snapshot {
            format_version: Snapshot::FORMAT_VERSION,
            roles: db.roles.values().cloned().collect(),
            users: db.users.values().cloned().collect(),
            outbox: db.outbox.clone(),
            inbox: db
                .inbox
                .iter()
                .map(|((id, consumer), at)| InboxRow { message_id: *id, consumer: consumer.clone(), processed_at: *at })
                .collect(),
        })
    }

    async fn import(&self, snapshot: &Snapshot) -> RepoResult<()> {
        let mut db = self.lock();
        db.roles.extend(snapshot.roles.iter().map(|r| (r.id.0, r.clone())));
        db.users.extend(snapshot.users.iter().map(|u| (u.id.0, u.clone())));
        db.outbox.extend(snapshot.outbox.iter().cloned());
        db.inbox.extend(snapshot.inbox.iter().map(|i| ((i.message_id, i.consumer.clone()), i.processed_at)));
        Ok(())
    }
}
