//! Domínio do contexto **Usuários**.
//!
//! Regras de cadastro, verificação de e-mail, login com bloqueio por tentativas,
//! troca/reset de senha, ativação/desativação e papéis. Nenhuma dependência de
//! banco, HTTP ou criptografia de senha: o hash chega pronto do port `PasswordHasher`.

pub mod errors;
mod role;
mod user;
mod values;

pub use role::{Role, RoleState};
pub use user::{
    LOCKOUT_MINUTES, MAX_FAILED_LOGINS, RESET_TOKEN_HOURS, TokenPurpose, User, UserEvent, UserRole, UserState,
    UserStatus, UserToken, VERIFICATION_TOKEN_HOURS, session_accepted,
};
pub use values::{Email, PasswordHash, RoleId, UserId, password_policy, token_hash};
