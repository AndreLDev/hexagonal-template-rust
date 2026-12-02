//! Catálogo de erros do contexto. Códigos estáveis: a API e os testes dependem deles.

use kernel::{AppError, Timestamp};
use uuid::Uuid;

use crate::{UserStatus, password_policy};

pub fn user_not_found(id: Uuid) -> AppError {
    AppError::not_found("user.not_found", format!("Usuário {id} não encontrado."))
}
pub fn email_required() -> AppError {
    AppError::validation("user.email_required", "E-mail é obrigatório.")
}
pub fn email_invalid() -> AppError {
    AppError::validation("user.email_invalid", "E-mail inválido.")
}
pub fn email_in_use() -> AppError {
    AppError::conflict("user.email_in_use", "E-mail já cadastrado.")
}
pub fn name_required() -> AppError {
    AppError::validation("user.name_required", "Nome é obrigatório.")
}
pub fn name_too_long() -> AppError {
    AppError::validation("user.name_too_long", "Nome excede 150 caracteres.")
}
pub fn password_too_short() -> AppError {
    AppError::validation(
        "user.password_too_short",
        format!("Senha deve ter ao menos {} caracteres.", password_policy::MIN_LENGTH),
    )
}
pub fn password_too_long() -> AppError {
    AppError::validation(
        "user.password_too_long",
        format!("Senha deve ter no máximo {} caracteres.", password_policy::MAX_LENGTH),
    )
}
pub fn password_too_weak() -> AppError {
    AppError::validation("user.password_too_weak", "Senha deve conter letra maiúscula, minúscula e número.")
}
pub fn password_reused() -> AppError {
    AppError::validation("user.password_reused", "A nova senha deve ser diferente da atual.")
}
/// Mensagem única para credencial inválida: não revela se o e-mail existe.
pub fn invalid_credentials() -> AppError {
    AppError::validation("user.invalid_credentials", "E-mail ou senha inválidos.")
}
pub fn locked(until: Timestamp) -> AppError {
    AppError::conflict("user.locked", format!("Usuário bloqueado até {until} por excesso de tentativas."))
}
pub fn not_verified() -> AppError {
    AppError::conflict("user.not_verified", "E-mail ainda não verificado.")
}
pub fn deactivated() -> AppError {
    AppError::conflict("user.deactivated", "Usuário desativado.")
}
pub fn already_verified() -> AppError {
    AppError::conflict("user.already_verified", "E-mail já verificado.")
}
pub fn invalid_token() -> AppError {
    AppError::validation("user.invalid_token", "Token inválido ou expirado.")
}
pub fn invalid_transition(from: UserStatus, action: &str) -> AppError {
    AppError::conflict(
        "user.invalid_transition",
        format!("Não é possível {action} um usuário com status {}.", from.as_str()),
    )
}
pub fn role_already_assigned() -> AppError {
    AppError::conflict("user.role_already_assigned", "Papel já atribuído ao usuário.")
}
pub fn role_not_assigned() -> AppError {
    AppError::not_found("user.role_not_assigned", "Papel não está atribuído ao usuário.")
}
pub fn role_from_other_tenant() -> AppError {
    AppError::validation("user.role_other_tenant", "Papel pertence a outro tenant.")
}

pub fn role_not_found(id: Uuid) -> AppError {
    AppError::not_found("role.not_found", format!("Papel {id} não encontrado."))
}
pub fn role_name_required() -> AppError {
    AppError::validation("role.name_required", "Nome do papel é obrigatório.")
}
pub fn role_name_invalid() -> AppError {
    AppError::validation(
        "role.name_invalid",
        "Nome do papel deve ter até 50 caracteres: letras, números, '-' ou '_'.",
    )
}
pub fn role_name_in_use() -> AppError {
    AppError::conflict("role.name_in_use", "Já existe um papel com este nome.")
}
