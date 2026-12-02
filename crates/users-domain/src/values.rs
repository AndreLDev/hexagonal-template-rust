use kernel::{AppResult, id_type};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::errors;

id_type!(
    /// Identificador do usuário.
    UserId
);
id_type!(
    /// Identificador do papel.
    RoleId
);

/// E-mail normalizado (minúsculas, sem espaços). Único por tenant.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Email(String);

impl Email {
    pub const MAX_LENGTH: usize = 254;

    pub fn parse(raw: &str) -> AppResult<Self> {
        let value = raw.trim().to_lowercase();
        if value.is_empty() {
            return Err(errors::email_required());
        }
        if value.len() > Self::MAX_LENGTH || value.chars().any(char::is_whitespace) {
            return Err(errors::email_invalid());
        }
        let Some(at) = value.find('@') else { return Err(errors::email_invalid()) };
        let domain = &value[at + 1..];
        let valid = at > 0
            && !domain.contains('@')
            && domain.find('.').is_some_and(|dot| dot > 0)
            && !domain.ends_with('.');
        if valid { Ok(Self(value)) } else { Err(errors::email_invalid()) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Hash de senha produzido pelo port `PasswordHasher`. O domínio só o guarda.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHash(pub String);

/// Regras de senha. A senha em claro nunca sai da camada de aplicação.
pub mod password_policy {
    use kernel::AppResult;

    use crate::errors;

    pub const MIN_LENGTH: usize = 8;
    pub const MAX_LENGTH: usize = 128;

    pub fn validate(password: &str) -> AppResult<()> {
        let len = password.chars().count();
        if len < MIN_LENGTH {
            return Err(errors::password_too_short());
        }
        if len > MAX_LENGTH {
            return Err(errors::password_too_long());
        }
        let upper = password.chars().any(char::is_uppercase);
        let lower = password.chars().any(char::is_lowercase);
        let digit = password.chars().any(|c| c.is_ascii_digit());
        if !(upper && lower && digit) {
            return Err(errors::password_too_weak());
        }
        Ok(())
    }
}

/// Tokens (verificação de e-mail, reset de senha) são guardados como SHA-256, nunca em claro.
pub fn token_hash(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}
