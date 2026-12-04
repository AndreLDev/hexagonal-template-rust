//! Casos de uso (commands + queries). Adapters primários só conhecem [`UsersService`].

use std::sync::Arc;

use kernel::{AppError, AppResult, Clock, IdGenerator, Paged, TenantId};
use serde::Deserialize;
use users_domain::{Email, Role, RoleId, User, UserId, errors, password_policy};
use uuid::Uuid;

use crate::authz::Requester;
use crate::dto::{RoleDto, UserDto, UserListFilter, UserSummaryDto};
use crate::events;
use crate::ports::{PasswordHasher, RepoError, RoleRepository, TokenGenerator, UserQueries, UserRepository};

/// Entradas dos commands. `Deserialize` permite que o adapter HTTP as use diretamente.
pub mod commands_input {
    use super::*;

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct RegisterUser {
        pub email: String,
        pub name: String,
        pub password: String,
    }
    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct VerifyEmail {
        pub email: String,
        pub token: String,
    }
    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Login {
        pub email: String,
        pub password: String,
    }
    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ChangePassword {
        pub current_password: String,
        pub new_password: String,
    }
    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct ResetPassword {
        pub email: String,
        pub token: String,
        pub new_password: String,
    }
    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CreateRole {
        pub name: String,
        pub description: Option<String>,
    }
}

pub use commands_input as Commands;
use commands_input::*;

/// Dependências do serviço: todos são PORTS (trait objects), injetados pela composition root.
#[derive(Clone)]
pub struct UsersService {
    pub users: Arc<dyn UserRepository>,
    pub roles: Arc<dyn RoleRepository>,
    pub queries: Arc<dyn UserQueries>,
    pub hasher: Arc<dyn PasswordHasher>,
    pub tokens: Arc<dyn TokenGenerator>,
    pub clock: Arc<dyn Clock>,
    pub ids: Arc<dyn IdGenerator>,
}

impl UsersService {
    // ---------- Commands ----------

    pub async fn register(&self, tenant: TenantId, cmd: RegisterUser) -> AppResult<Uuid> {
        let email = Email::parse(&cmd.email)?;
        password_policy::validate(&cmd.password)?;

        // Verificação amigável; a garantia final é o índice único (tenant, email).
        if self.users.email_exists(tenant, &email).await? {
            return Err(errors::email_in_use());
        }

        let mut user = User::register(
            UserId(self.ids.new_id()),
            tenant,
            email,
            &cmd.name,
            self.hasher.hash(&cmd.password),
            self.ids.new_id(),
            &self.tokens.generate(),
            self.clock.now(),
        )?;

        match self.save(&mut user).await {
            Err(e) if e.code == "duplicate" => Err(errors::email_in_use()),
            other => other.map(|()| user.id().0),
        }
    }

    pub async fn verify_email(&self, tenant: TenantId, cmd: VerifyEmail) -> AppResult<()> {
        let Some(mut user) = self.find_by_email(tenant, &cmd.email).await? else {
            return Err(errors::invalid_token());
        };
        user.verify_email(&cmd.token, self.clock.now())?;
        self.save(&mut user).await
    }

    pub async fn login(&self, tenant: TenantId, cmd: Login) -> AppResult<Uuid> {
        let Some(mut user) = self.find_by_email(tenant, &cmd.email).await? else {
            // Gasta o mesmo tempo de um hash real: a resposta não revela se o e-mail existe.
            let _ = self.hasher.hash(&cmd.password);
            return Err(errors::invalid_credentials());
        };

        let now = self.clock.now();
        // Bloqueado: nem confere a senha.
        let matches = !user.is_locked(now) && self.hasher.verify(&cmd.password, user.password_hash());
        let result = user.register_login_attempt(matches, now);

        // Grava mesmo em caso de falha: o contador de tentativas faz parte da regra.
        self.save(&mut user).await?;
        result.map(|()| user.id().0)
    }

    pub async fn change_password(&self, tenant: TenantId, user_id: Uuid, cmd: ChangePassword) -> AppResult<()> {
        let mut user = self.load(tenant, user_id).await?;
        password_policy::validate(&cmd.new_password)?;
        let current_matches = self.hasher.verify(&cmd.current_password, user.password_hash());
        let new_equals_current = self.hasher.verify(&cmd.new_password, user.password_hash());
        let new_hash = self.hasher.hash(&cmd.new_password);
        user.change_password(current_matches, new_equals_current, new_hash, self.clock.now())?;
        self.save(&mut user).await
    }

    /// Sempre `Ok`: a resposta não revela se o e-mail está cadastrado.
    pub async fn request_password_reset(&self, tenant: TenantId, email: &str) -> AppResult<()> {
        let Some(mut user) = self.find_by_email(tenant, email).await? else { return Ok(()) };
        if user.request_password_reset(self.ids.new_id(), &self.tokens.generate(), self.clock.now()).is_err() {
            return Ok(());
        }
        self.save(&mut user).await
    }

    pub async fn reset_password(&self, tenant: TenantId, cmd: ResetPassword) -> AppResult<()> {
        password_policy::validate(&cmd.new_password)?;
        let Some(mut user) = self.find_by_email(tenant, &cmd.email).await? else {
            return Err(errors::invalid_token());
        };
        user.reset_password(&cmd.token, self.hasher.hash(&cmd.new_password), self.clock.now())?;
        self.save(&mut user).await
    }

    // ---------- Administração (autorização pelo `Requester`) ----------

    /// O próprio usuário, ou o administrador.
    pub async fn rename(&self, by: &Requester, tenant: TenantId, user_id: Uuid, name: &str) -> AppResult<()> {
        by.require_self_or_admin(user_id)?;
        let mut user = self.load(tenant, user_id).await?;
        user.rename(name, self.clock.now())?;
        self.save(&mut user).await
    }

    pub async fn deactivate(&self, by: &Requester, tenant: TenantId, user_id: Uuid) -> AppResult<()> {
        by.require_admin()?;
        if by.user_id == user_id {
            return Err(AppError::validation("user.self_deactivate", "Você não pode desativar a própria conta."));
        }
        let mut user = self.load(tenant, user_id).await?;
        user.deactivate(self.clock.now())?;
        self.save(&mut user).await
    }

    pub async fn reactivate(&self, by: &Requester, tenant: TenantId, user_id: Uuid) -> AppResult<()> {
        by.require_admin()?;
        let mut user = self.load(tenant, user_id).await?;
        user.reactivate(self.clock.now())?;
        self.save(&mut user).await
    }

    pub async fn create_role(&self, by: &Requester, tenant: TenantId, cmd: CreateRole) -> AppResult<Uuid> {
        by.require_admin()?;
        self.insert_role(tenant, cmd).await
    }

    async fn insert_role(&self, tenant: TenantId, cmd: CreateRole) -> AppResult<Uuid> {
        let mut role =
            Role::create(RoleId(self.ids.new_id()), tenant, &cmd.name, cmd.description.as_deref(), self.clock.now())?;
        if self.roles.name_exists(tenant, role.name()).await? {
            return Err(errors::role_name_in_use());
        }
        match self.roles.insert(&mut role).await {
            Ok(()) => Ok(role.id().0),
            Err(RepoError::Duplicate) => Err(errors::role_name_in_use()),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn assign_role(&self, by: &Requester, tenant: TenantId, user_id: Uuid, role_id: Uuid) -> AppResult<()> {
        by.require_admin()?;
        self.give_role(tenant, user_id, role_id).await
    }

    pub async fn revoke_role(&self, by: &Requester, tenant: TenantId, user_id: Uuid, role_id: Uuid) -> AppResult<()> {
        by.require_admin()?;
        self.take_role(tenant, user_id, role_id).await
    }

    async fn give_role(&self, tenant: TenantId, user_id: Uuid, role_id: Uuid) -> AppResult<()> {
        let mut user = self.load(tenant, user_id).await?;
        let role = self.roles.get(tenant, RoleId(role_id)).await?.ok_or_else(|| errors::role_not_found(role_id))?;
        user.assign_role(&role, self.clock.now())?;
        self.save(&mut user).await
    }

    async fn take_role(&self, tenant: TenantId, user_id: Uuid, role_id: Uuid) -> AppResult<()> {
        let mut user = self.load(tenant, user_id).await?;
        user.revoke_role(RoleId(role_id), self.clock.now())?;
        self.save(&mut user).await
    }

    /// Cria (ou promove) um usuário já verificado com o papel informado (criado se não existir).
    /// Usado pelo admin no painel e na preparação do banco ([`Requester::system`]).
    pub async fn create_member(
        &self,
        by: &Requester,
        tenant: TenantId,
        email: &str,
        name: &str,
        password: &str,
        role: &str,
    ) -> AppResult<Uuid> {
        by.require_admin()?;
        let email = Email::parse(email)?;
        let role_id = self.ensure_role(tenant, role).await?;
        let mut user = match self.users.get_by_email(tenant, &email).await? {
            Some(existing) => existing,
            None => {
                password_policy::validate(password)?;
                let token = self.tokens.generate();
                let now = self.clock.now();
                let mut user = User::register(
                    UserId(self.ids.new_id()),
                    tenant,
                    email,
                    name,
                    self.hasher.hash(password),
                    self.ids.new_id(),
                    &token,
                    now,
                )?;
                user.verify_email(&token, now)?;
                // Conta criada pelo administrador: não envia e-mail de verificação.
                user.take_events();
                user
            }
        };
        let role = self.roles.get(tenant, RoleId(role_id)).await?.ok_or_else(|| errors::role_not_found(role_id))?;
        match user.assign_role(&role, self.clock.now()) {
            Ok(()) => self.save(&mut user).await?,
            Err(e) if e.code == "user.role_already_assigned" => {}
            Err(e) => return Err(e),
        }
        Ok(user.id().0)
    }

    async fn ensure_role(&self, tenant: TenantId, name: &str) -> AppResult<Uuid> {
        let normalized = Role::normalize_name(name)?;
        if let Some(role) = self.queries.list_roles(tenant).await?.into_iter().find(|r| r.name == normalized) {
            return Ok(role.id);
        }
        self.insert_role(tenant, CreateRole { name: normalized, description: None }).await
    }

    /// Papéis ATUAIS de uma sessão, ou `None` se ela não vale mais (conta desativada,
    /// senha trocada ou papel retirado depois de `issued_at`). Usado a cada requisição
    /// autenticada para não confiar nos papéis gravados no token.
    pub async fn session_roles(
        &self,
        tenant: TenantId,
        user_id: Uuid,
        issued_at: i64,
    ) -> AppResult<Option<Vec<String>>> {
        let Some(user) = self.users.get(tenant, UserId(user_id)).await? else { return Ok(None) };
        if !user.accepts_session(issued_at) {
            return Ok(None);
        }
        let names: std::collections::HashMap<Uuid, String> =
            self.queries.list_roles(tenant).await?.into_iter().map(|r| (r.id, r.name)).collect();
        Ok(Some(user.state().roles.iter().filter_map(|r| names.get(&r.role_id.0).cloned()).collect()))
    }

    // ---------- Queries (lado de leitura: não passam pelo domínio) ----------

    /// O próprio usuário, ou o administrador.
    pub async fn get_user(&self, by: &Requester, tenant: TenantId, id: Uuid) -> AppResult<UserDto> {
        by.require_self_or_admin(id)?;
        self.session_user(tenant, id).await
    }

    /// Dados do usuário que acabou de se autenticar (login), para
    /// montar a sessão. Não é uma consulta para adapters expostos sem autenticação prévia.
    pub async fn session_user(&self, tenant: TenantId, id: Uuid) -> AppResult<UserDto> {
        self.queries.get_user(tenant, id).await?.ok_or_else(|| errors::user_not_found(id))
    }

    pub async fn list_users(
        &self,
        by: &Requester,
        tenant: TenantId,
        filter: UserListFilter,
    ) -> AppResult<Paged<UserSummaryDto>> {
        by.require_admin()?;
        Ok(self.queries.list_users(tenant, &filter.normalized()).await?)
    }

    pub async fn list_roles(&self, by: &Requester, tenant: TenantId) -> AppResult<Vec<RoleDto>> {
        by.require_admin()?;
        Ok(self.queries.list_roles(tenant).await?)
    }

    // ---------- Auxiliares ----------

    async fn load(&self, tenant: TenantId, id: Uuid) -> AppResult<User> {
        self.users.get(tenant, UserId(id)).await?.ok_or_else(|| errors::user_not_found(id))
    }

    async fn find_by_email(&self, tenant: TenantId, raw: &str) -> AppResult<Option<User>> {
        match Email::parse(raw) {
            Ok(email) => Ok(self.users.get_by_email(tenant, &email).await?),
            Err(_) => Ok(None),
        }
    }

    /// Eventos de domínio → outbox, gravados junto com o agregado.
    async fn save(&self, user: &mut User) -> AppResult<()> {
        let outbox = events::to_outbox(user.tenant_id(), user.id(), user.take_events(), self.ids.as_ref());
        Ok(self.users.save(user, outbox).await?)
    }
}
