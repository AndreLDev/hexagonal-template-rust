use chrono::Duration;
use kernel::{AppResult, TenantId, Timestamp};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Email, PasswordHash, Role, RoleId, UserId, errors, token_hash};

pub const MAX_FAILED_LOGINS: i32 = 5;
pub const LOCKOUT_MINUTES: i64 = 15;
pub const VERIFICATION_TOKEN_HOURS: i64 = 24;
pub const RESET_TOKEN_HOURS: i64 = 1;
pub const NAME_MAX_LENGTH: usize = 150;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserStatus {
    PendingVerification,
    Active,
    Deactivated,
}

impl UserStatus {
    /// Enums são gravados como texto (portável e legível no banco).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingVerification => "PendingVerification",
            Self::Active => "Active",
            Self::Deactivated => "Deactivated",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "PendingVerification" => Some(Self::PendingVerification),
            "Active" => Some(Self::Active),
            "Deactivated" => Some(Self::Deactivated),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenPurpose {
    EmailVerification,
    PasswordReset,
}

impl TokenPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmailVerification => "EmailVerification",
            Self::PasswordReset => "PasswordReset",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "EmailVerification" => Some(Self::EmailVerification),
            "PasswordReset" => Some(Self::PasswordReset),
            _ => None,
        }
    }
}

/// Atribuição de papel (entidade filha: só existe dentro do agregado User).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRole {
    pub role_id: RoleId,
    pub assigned_at: Timestamp,
}

/// Token de uso único, guardado como hash (entidade filha).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserToken {
    pub id: Uuid,
    pub purpose: TokenPurpose,
    pub token_hash: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub used_at: Option<Timestamp>,
}

impl UserToken {
    fn is_usable(&self, now: Timestamp) -> bool {
        self.used_at.is_none() && now < self.expires_at
    }
}

/// Estado persistível do usuário. Os adapters LEEM este estado para gravar e o
/// reconstituem com [`User::from_state`]; só os métodos do agregado o alteram.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserState {
    pub id: UserId,
    pub tenant_id: TenantId,
    pub email: Email,
    pub name: String,
    pub password_hash: PasswordHash,
    pub status: UserStatus,
    pub created_at: Timestamp,
    pub email_verified_at: Option<Timestamp>,
    pub last_login_at: Option<Timestamp>,
    pub failed_login_attempts: i32,
    pub locked_until: Option<Timestamp>,
    pub deactivated_at: Option<Timestamp>,
    /// Sessões (JWT) emitidas antes deste instante deixam de valer: troca de senha,
    /// desativação ou papel retirado encerram os acessos abertos na hora.
    #[serde(default)]
    pub sessions_valid_after: Option<Timestamp>,
    pub roles: Vec<UserRole>,
    /// Apenas tokens ainda não usados são carregados; usados ficam como histórico no banco.
    pub tokens: Vec<UserToken>,
    /// Concorrência otimista: 0 = ainda não gravado.
    pub version: i64,
}

/// Eventos de domínio: fatos internos ao contexto. A aplicação decide quais viram
/// eventos de integração (outbox).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserEvent {
    Registered { email: String, name: String, verification_token: String },
    EmailVerified,
    LoggedIn,
    LoginFailed { attempts: i32 },
    LockedOut { until: Timestamp },
    PasswordChanged,
    PasswordResetRequested { email: String, reset_token: String },
    Renamed { name: String },
    Deactivated,
    Reactivated,
    RoleAssigned { role_id: RoleId },
    RoleRevoked { role_id: RoleId },
}

/// Regra de validade de sessão, também usada pelo lado de leitura (sem carregar o agregado).
/// Comparação em segundos inteiros: um login feito no mesmo segundo do encerramento vale.
pub fn session_accepted(status: UserStatus, sessions_valid_after: Option<Timestamp>, issued_at: i64) -> bool {
    status == UserStatus::Active && sessions_valid_after.is_none_or(|t| issued_at >= t.timestamp())
}

/// Agregado Usuário.
#[derive(Debug, Clone)]
pub struct User {
    state: UserState,
    events: Vec<(UserEvent, Timestamp)>,
}

fn normalize_name(raw: &str) -> AppResult<String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(errors::name_required());
    }
    if name.chars().count() > NAME_MAX_LENGTH {
        return Err(errors::name_too_long());
    }
    Ok(name.to_string())
}

impl User {
    /// Cadastro. `verification_token` é aleatório e em claro: vai por e-mail; só o hash fica.
    #[allow(clippy::too_many_arguments)]
    pub fn register(
        id: UserId,
        tenant_id: TenantId,
        email: Email,
        name: &str,
        password_hash: PasswordHash,
        token_id: Uuid,
        verification_token: &str,
        now: Timestamp,
    ) -> AppResult<Self> {
        let name = normalize_name(name)?;
        let mut user = Self {
            state: UserState {
                id,
                tenant_id,
                email,
                name,
                password_hash,
                status: UserStatus::PendingVerification,
                created_at: now,
                email_verified_at: None,
                last_login_at: None,
                failed_login_attempts: 0,
                locked_until: None,
                deactivated_at: None,
                sessions_valid_after: None,
                roles: Vec::new(),
                tokens: Vec::new(),
                version: 0,
            },
            events: Vec::new(),
        };
        user.issue_token(
            token_id,
            TokenPurpose::EmailVerification,
            verification_token,
            Duration::hours(VERIFICATION_TOKEN_HOURS),
            now,
        );
        let event = UserEvent::Registered {
            email: user.state.email.as_str().to_string(),
            name: user.state.name.clone(),
            verification_token: verification_token.to_string(),
        };
        user.raise(event, now);
        Ok(user)
    }

    /// Reconstitui a partir do armazenamento (usado só por adapters).
    pub fn from_state(state: UserState) -> Self {
        Self { state, events: Vec::new() }
    }

    pub fn state(&self) -> &UserState {
        &self.state
    }
    pub fn id(&self) -> UserId {
        self.state.id
    }
    pub fn tenant_id(&self) -> TenantId {
        self.state.tenant_id
    }
    pub fn status(&self) -> UserStatus {
        self.state.status
    }
    pub fn password_hash(&self) -> &PasswordHash {
        &self.state.password_hash
    }
    pub fn is_locked(&self, now: Timestamp) -> bool {
        self.state.locked_until.is_some_and(|until| until > now)
    }

    /// Uma sessão emitida em `issued_at` (segundos Unix, como o `iat` do JWT) ainda vale?
    /// Só para contas ativas e emitidas depois do último encerramento de sessões.
    pub fn accepts_session(&self, issued_at: i64) -> bool {
        session_accepted(self.state.status, self.state.sessions_valid_after, issued_at)
    }

    /// Retira os eventos pendentes (a aplicação mapeia para o outbox antes de gravar).
    pub fn take_events(&mut self) -> Vec<(UserEvent, Timestamp)> {
        std::mem::take(&mut self.events)
    }
    pub fn pending_events(&self) -> impl Iterator<Item = &UserEvent> {
        self.events.iter().map(|(e, _)| e)
    }

    /// Chamado pelo adapter após gravar com sucesso.
    pub fn mark_persisted(&mut self, version: i64) {
        self.state.version = version;
    }

    pub fn verify_email(&mut self, raw_token: &str, now: Timestamp) -> AppResult<()> {
        if self.state.status != UserStatus::PendingVerification {
            return Err(errors::already_verified());
        }
        self.consume_token(TokenPurpose::EmailVerification, raw_token, now)?;
        self.state.status = UserStatus::Active;
        self.state.email_verified_at = Some(now);
        self.raise(UserEvent::EmailVerified, now);
        Ok(())
    }

    /// Regra de login. A senha é conferida pelo port `PasswordHasher`; o domínio decide o
    /// que acontece com o resultado (contador de falhas, bloqueio, status).
    pub fn register_login_attempt(&mut self, password_matches: bool, now: Timestamp) -> AppResult<()> {
        if self.state.status == UserStatus::Deactivated {
            return Err(errors::deactivated());
        }
        if let Some(until) = self.state.locked_until.filter(|until| *until > now) {
            return Err(errors::locked(until));
        }

        if !password_matches {
            self.state.failed_login_attempts += 1;
            let attempts = self.state.failed_login_attempts;
            self.raise(UserEvent::LoginFailed { attempts }, now);
            if attempts >= MAX_FAILED_LOGINS {
                let until = now + Duration::minutes(LOCKOUT_MINUTES);
                self.state.locked_until = Some(until);
                self.state.failed_login_attempts = 0;
                self.raise(UserEvent::LockedOut { until }, now);
            }
            return Err(errors::invalid_credentials());
        }

        if self.state.status == UserStatus::PendingVerification {
            return Err(errors::not_verified());
        }

        self.state.failed_login_attempts = 0;
        self.state.locked_until = None;
        self.state.last_login_at = Some(now);
        self.raise(UserEvent::LoggedIn, now);
        Ok(())
    }

    pub fn change_password(
        &mut self,
        current_matches: bool,
        new_equals_current: bool,
        new_hash: PasswordHash,
        now: Timestamp,
    ) -> AppResult<()> {
        if self.state.status == UserStatus::Deactivated {
            return Err(errors::deactivated());
        }
        if !current_matches {
            return Err(errors::invalid_credentials());
        }
        if new_equals_current {
            return Err(errors::password_reused());
        }
        self.set_password(new_hash, now);
        Ok(())
    }

    pub fn request_password_reset(&mut self, token_id: Uuid, reset_token: &str, now: Timestamp) -> AppResult<()> {
        if self.state.status == UserStatus::Deactivated {
            return Err(errors::deactivated());
        }
        // Um novo pedido invalida os anteriores.
        for token in &mut self.state.tokens {
            if token.purpose == TokenPurpose::PasswordReset && token.is_usable(now) {
                token.used_at = Some(now);
            }
        }
        self.issue_token(token_id, TokenPurpose::PasswordReset, reset_token, Duration::hours(RESET_TOKEN_HOURS), now);
        let event = UserEvent::PasswordResetRequested {
            email: self.state.email.as_str().to_string(),
            reset_token: reset_token.to_string(),
        };
        self.raise(event, now);
        Ok(())
    }

    pub fn reset_password(&mut self, raw_token: &str, new_hash: PasswordHash, now: Timestamp) -> AppResult<()> {
        if self.state.status == UserStatus::Deactivated {
            return Err(errors::deactivated());
        }
        self.consume_token(TokenPurpose::PasswordReset, raw_token, now)?;
        self.set_password(new_hash, now);
        // Quem recebeu o código no e-mail provou ser dono da conta: desbloqueia.
        self.state.locked_until = None;
        self.state.failed_login_attempts = 0;
        Ok(())
    }

    pub fn rename(&mut self, name: &str, now: Timestamp) -> AppResult<()> {
        let name = normalize_name(name)?;
        if name == self.state.name {
            return Ok(());
        }
        self.state.name = name.clone();
        self.raise(UserEvent::Renamed { name }, now);
        Ok(())
    }

    pub fn deactivate(&mut self, now: Timestamp) -> AppResult<()> {
        if self.state.status == UserStatus::Deactivated {
            return Err(errors::invalid_transition(self.state.status, "desativar"));
        }
        self.state.status = UserStatus::Deactivated;
        self.state.deactivated_at = Some(now);
        self.end_sessions(now);
        self.raise(UserEvent::Deactivated, now);
        Ok(())
    }

    pub fn reactivate(&mut self, now: Timestamp) -> AppResult<()> {
        if self.state.status != UserStatus::Deactivated {
            return Err(errors::invalid_transition(self.state.status, "reativar"));
        }
        // Volta para o estado anterior: verificado ou pendente de verificação.
        self.state.status =
            if self.state.email_verified_at.is_some() { UserStatus::Active } else { UserStatus::PendingVerification };
        self.state.deactivated_at = None;
        self.raise(UserEvent::Reactivated, now);
        Ok(())
    }

    pub fn assign_role(&mut self, role: &Role, now: Timestamp) -> AppResult<()> {
        if role.tenant_id() != self.state.tenant_id {
            return Err(errors::role_from_other_tenant());
        }
        if self.state.roles.iter().any(|r| r.role_id == role.id()) {
            return Err(errors::role_already_assigned());
        }
        self.state.roles.push(UserRole { role_id: role.id(), assigned_at: now });
        self.raise(UserEvent::RoleAssigned { role_id: role.id() }, now);
        Ok(())
    }

    pub fn revoke_role(&mut self, role_id: RoleId, now: Timestamp) -> AppResult<()> {
        let before = self.state.roles.len();
        self.state.roles.retain(|r| r.role_id != role_id);
        if self.state.roles.len() == before {
            return Err(errors::role_not_assigned());
        }
        self.end_sessions(now);
        self.raise(UserEvent::RoleRevoked { role_id }, now);
        Ok(())
    }

    fn set_password(&mut self, new_hash: PasswordHash, now: Timestamp) {
        self.state.password_hash = new_hash;
        self.end_sessions(now);
        self.raise(UserEvent::PasswordChanged, now);
    }

    /// Encerra todas as sessões abertas (os JWT emitidos até agora deixam de valer).
    fn end_sessions(&mut self, now: Timestamp) {
        self.state.sessions_valid_after = Some(now);
    }

    fn issue_token(&mut self, id: Uuid, purpose: TokenPurpose, raw: &str, lifetime: Duration, now: Timestamp) {
        self.state.tokens.push(UserToken {
            id,
            purpose,
            token_hash: token_hash(raw),
            created_at: now,
            expires_at: now + lifetime,
            used_at: None,
        });
    }

    fn consume_token(&mut self, purpose: TokenPurpose, raw: &str, now: Timestamp) -> AppResult<()> {
        if raw.trim().is_empty() {
            return Err(errors::invalid_token());
        }
        let hash = token_hash(raw);
        let token = self
            .state
            .tokens
            .iter_mut()
            .find(|t| t.purpose == purpose && t.token_hash == hash)
            .filter(|t| t.is_usable(now))
            .ok_or_else(errors::invalid_token)?;
        token.used_at = Some(now);
        Ok(())
    }

    fn raise(&mut self, event: UserEvent, at: Timestamp) {
        self.events.push((event, at));
    }
}

#[cfg(test)]
mod tests {
    //! Testes de domínio puro: sem banco, sem async, sem mocks.
    use chrono::{TimeZone, Utc};

    use super::*;
    use crate::password_policy;

    const TOKEN: &str = "token-de-verificacao";

    fn now() -> Timestamp {
        Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap()
    }
    fn tenant() -> TenantId {
        TenantId(Uuid::from_u128(1))
    }
    fn new_user() -> User {
        User::register(
            UserId(Uuid::now_v7()),
            tenant(),
            Email::parse("ana@exemplo.com").unwrap(),
            "Ana Souza",
            PasswordHash("hash-opaco".into()),
            Uuid::now_v7(),
            TOKEN,
            now(),
        )
        .unwrap()
    }
    fn active_user() -> User {
        let mut user = new_user();
        user.verify_email(TOKEN, now()).unwrap();
        user.take_events();
        user
    }

    #[test]
    fn sessoes_abertas_caem_ao_trocar_senha_desativar_ou_perder_papel() {
        let login = now().timestamp();
        let later = now() + Duration::minutes(5);

        let mut user = active_user();
        assert!(user.accepts_session(login));
        user.change_password(true, false, PasswordHash("nova".into()), later).unwrap();
        assert!(!user.accepts_session(login), "token antigo deixa de valer");
        assert!(user.accepts_session(later.timestamp()), "login novo vale");

        let mut user = active_user();
        let role = Role::create(RoleId(Uuid::now_v7()), tenant(), "vendas", None, now()).unwrap();
        user.assign_role(&role, now()).unwrap();
        user.revoke_role(role.id(), later).unwrap();
        assert!(!user.accepts_session(login));

        let mut user = active_user();
        user.deactivate(later).unwrap();
        assert!(!user.accepts_session(later.timestamp() + 60), "desativado não tem sessão");

        assert!(!new_user().accepts_session(login), "pendente de verificação não tem sessão");
    }

    #[test]
    fn email_e_normalizado_e_validado() {
        assert_eq!(Email::parse("  Ana@Exemplo.COM ").unwrap().as_str(), "ana@exemplo.com");
        for invalid in ["", "sem-arroba", "a@b", "a@@b.com", "a b@c.com", "a@b.com."] {
            assert!(Email::parse(invalid).is_err(), "deveria rejeitar {invalid:?}");
        }
    }

    #[test]
    fn politica_de_senha() {
        assert_eq!(password_policy::validate("Curta1").unwrap_err().code, "user.password_too_short");
        assert_eq!(password_policy::validate("semmaiuscula1").unwrap_err().code, "user.password_too_weak");
        assert!(password_policy::validate("SenhaForte123").is_ok());
    }

    #[test]
    fn cadastro_inicia_pendente_com_token_em_hash() {
        let user = new_user();
        assert_eq!(user.status(), UserStatus::PendingVerification);
        assert_eq!(user.state().tokens.len(), 1);
        assert_eq!(user.state().tokens[0].token_hash, token_hash(TOKEN));
        assert_ne!(user.state().tokens[0].token_hash, TOKEN);
    }

    #[test]
    fn verificacao_ativa_e_token_expira_em_24h() {
        let mut expired = new_user();
        let late = now() + Duration::hours(25);
        assert_eq!(expired.verify_email(TOKEN, late).unwrap_err().code, "user.invalid_token");

        let mut user = new_user();
        user.verify_email(TOKEN, now()).unwrap();
        assert_eq!(user.status(), UserStatus::Active);
    }

    #[test]
    fn pendente_nao_loga_mesmo_com_senha_certa() {
        assert_eq!(new_user().register_login_attempt(true, now()).unwrap_err().code, "user.not_verified");
    }

    #[test]
    fn cinco_falhas_bloqueiam_por_15_minutos() {
        let mut user = active_user();
        for _ in 0..MAX_FAILED_LOGINS {
            assert_eq!(user.register_login_attempt(false, now()).unwrap_err().code, "user.invalid_credentials");
        }
        assert!(user.is_locked(now()));
        assert!(user.pending_events().any(|e| matches!(e, UserEvent::LockedOut { .. })));
        assert_eq!(user.register_login_attempt(true, now() + Duration::minutes(14)).unwrap_err().code, "user.locked");
        assert!(user.register_login_attempt(true, now() + Duration::minutes(16)).is_ok());
    }

    #[test]
    fn reset_usa_token_uma_vez_invalida_anteriores_e_desbloqueia() {
        let mut user = active_user();
        for _ in 0..MAX_FAILED_LOGINS {
            let _ = user.register_login_attempt(false, now());
        }
        user.request_password_reset(Uuid::now_v7(), "reset-1", now()).unwrap();
        user.request_password_reset(Uuid::now_v7(), "reset-2", now()).unwrap();

        let new_hash = || PasswordHash("novo".into());
        assert!(user.reset_password("reset-1", new_hash(), now()).is_err());
        user.reset_password("reset-2", new_hash(), now()).unwrap();
        assert!(!user.is_locked(now()));
        assert!(user.reset_password("reset-2", new_hash(), now()).is_err());
    }

    #[test]
    fn troca_de_senha_exige_atual_e_nova_diferente() {
        let mut user = active_user();
        let h = || PasswordHash("novo".into());
        assert_eq!(user.change_password(false, false, h(), now()).unwrap_err().code, "user.invalid_credentials");
        assert_eq!(user.change_password(true, true, h(), now()).unwrap_err().code, "user.password_reused");
        user.change_password(true, false, h(), now()).unwrap();
        assert_eq!(user.password_hash().0, "novo");
    }

    #[test]
    fn desativado_nao_loga_e_reativacao_restaura_status() {
        let mut user = active_user();
        user.deactivate(now()).unwrap();
        assert_eq!(user.register_login_attempt(true, now()).unwrap_err().code, "user.deactivated");
        assert!(user.deactivate(now()).is_err());
        user.reactivate(now()).unwrap();
        assert_eq!(user.status(), UserStatus::Active);
    }

    #[test]
    fn papeis_sem_duplicidade_e_do_mesmo_tenant() {
        let mut user = active_user();
        let admin = Role::create(RoleId(Uuid::now_v7()), tenant(), "Admin", None, now()).unwrap();
        let foreign = Role::create(RoleId(Uuid::now_v7()), TenantId(Uuid::from_u128(2)), "admin", None, now()).unwrap();

        user.assign_role(&admin, now()).unwrap();
        assert_eq!(user.assign_role(&admin, now()).unwrap_err().code, "user.role_already_assigned");
        assert_eq!(user.assign_role(&foreign, now()).unwrap_err().code, "user.role_other_tenant");
        user.revoke_role(admin.id(), now()).unwrap();
        assert!(user.revoke_role(admin.id(), now()).is_err());
    }

    #[test]
    fn nome_de_papel_normalizado() {
        assert_eq!(Role::normalize_name(" Financeiro ").unwrap(), "financeiro");
        assert!(Role::normalize_name("com espaço").is_err());
        assert!(Role::normalize_name("acentuação").is_err());
    }
}
