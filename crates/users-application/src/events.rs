//! Eventos de INTEGRAÇÃO (published language): só primitivos, nome versionado.
//! Mudança incompatível = novo nome com `.v2`.
//!
//! Trade-off do template: os tokens viajam no payload até o handler de e-mail e ficam no
//! outbox. Expiram rápido e o usuário guarda só o hash; em produção considere criptografar
//! o payload ou expurgar mensagens processadas.

use kernel::{IdGenerator, TenantId, Timestamp};
use serde::{Deserialize, Serialize};
use users_domain::{UserEvent, UserId};
use uuid::Uuid;

use crate::ports::OutboxMessage;

pub const USER_REGISTERED_V1: &str = "users.user_registered.v1";
pub const PASSWORD_RESET_REQUESTED_V1: &str = "users.password_reset_requested.v1";
pub const USER_DEACTIVATED_V1: &str = "users.user_deactivated.v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRegisteredV1 {
    pub user_id: Uuid,
    pub email: String,
    pub name: String,
    pub verification_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordResetRequestedV1 {
    pub user_id: Uuid,
    pub email: String,
    pub reset_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDeactivatedV1 {
    pub user_id: Uuid,
}

/// Decide quais eventos de domínio saem do contexto. Os demais ficam internos.
pub fn to_outbox(
    tenant: TenantId,
    user_id: UserId,
    events: Vec<(UserEvent, Timestamp)>,
    ids: &dyn IdGenerator,
) -> Vec<OutboxMessage> {
    events
        .into_iter()
        .filter_map(|(event, at)| {
            let (event_type, payload) = match event {
                UserEvent::Registered { email, name, verification_token } => (
                    USER_REGISTERED_V1,
                    serde_json::to_string(&UserRegisteredV1 { user_id: user_id.0, email, name, verification_token }),
                ),
                UserEvent::PasswordResetRequested { email, reset_token } => (
                    PASSWORD_RESET_REQUESTED_V1,
                    serde_json::to_string(&PasswordResetRequestedV1 { user_id: user_id.0, email, reset_token }),
                ),
                UserEvent::Deactivated => {
                    (USER_DEACTIVATED_V1, serde_json::to_string(&UserDeactivatedV1 { user_id: user_id.0 }))
                }
                _ => return None,
            };
            Some(OutboxMessage {
                id: ids.new_id(),
                tenant_id: tenant,
                event_type: event_type.to_string(),
                payload: payload.expect("eventos de integração sempre serializam"),
                occurred_at: at,
                processed_at: None,
                attempts: 0,
                last_error: None,
            })
        })
        .collect()
}
