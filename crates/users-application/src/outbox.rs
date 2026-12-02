//! Despacho do outbox: lê mensagens pendentes e entrega aos handlers (at-least-once).
//! Handlers são idempotentes via [`Inbox`]. Trocar o despacho in-process por um broker
//! (RabbitMQ, SQS, NATS) = outro adapter que publica e um consumidor que chama os handlers.

use std::sync::Arc;

use async_trait::async_trait;
use kernel::{AppError, AppResult, Clock};

use crate::events::{PASSWORD_RESET_REQUESTED_V1, PasswordResetRequestedV1, USER_REGISTERED_V1, UserRegisteredV1};
use crate::ports::{EmailMessage, EmailSender, Inbox, OutboxMessage, OutboxStore};

pub const MAX_ATTEMPTS: i32 = 10;

#[async_trait]
pub trait IntegrationHandler: Send + Sync {
    /// Nome estável do consumidor (chave do Inbox).
    fn name(&self) -> &'static str;
    fn handles(&self, event_type: &str) -> bool;
    async fn handle(&self, message: &OutboxMessage) -> AppResult<()>;
}

pub struct OutboxDispatcher {
    outbox: Arc<dyn OutboxStore>,
    handlers: Vec<Arc<dyn IntegrationHandler>>,
    clock: Arc<dyn Clock>,
}

impl OutboxDispatcher {
    pub fn new(
        outbox: Arc<dyn OutboxStore>,
        handlers: Vec<Arc<dyn IntegrationHandler>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self { outbox, handlers, clock }
    }

    /// Entrega um lote. Retorna quantas mensagens foram processadas com sucesso.
    pub async fn dispatch_pending(&self, batch: u32) -> AppResult<usize> {
        let mut delivered = 0;
        for message in self.outbox.fetch_pending(batch, MAX_ATTEMPTS).await? {
            match self.deliver(&message).await {
                Ok(()) => {
                    self.outbox.mark_processed(message.id, self.clock.now()).await?;
                    delivered += 1;
                }
                Err(err) => {
                    tracing::warn!(id = %message.id, kind = %message.event_type, %err, "falha ao entregar mensagem");
                    self.outbox.mark_failed(message.id, &err.to_string()).await?;
                }
            }
        }
        Ok(delivered)
    }

    /// Entrega uma mensagem a todos os handlers interessados (também usado para reentrega).
    pub async fn deliver(&self, message: &OutboxMessage) -> AppResult<()> {
        for handler in self.handlers.iter().filter(|h| h.handles(&message.event_type)) {
            handler.handle(message).await?;
        }
        Ok(())
    }
}

/// Efeito colateral assíncrono: e-mails de verificação e de reset de senha.
pub struct EmailNotifications {
    pub email: Arc<dyn EmailSender>,
    pub inbox: Arc<dyn Inbox>,
    pub clock: Arc<dyn Clock>,
}

#[async_trait]
impl IntegrationHandler for EmailNotifications {
    fn name(&self) -> &'static str {
        "users.email_notifications"
    }

    fn handles(&self, event_type: &str) -> bool {
        event_type == USER_REGISTERED_V1 || event_type == PASSWORD_RESET_REQUESTED_V1
    }

    async fn handle(&self, message: &OutboxMessage) -> AppResult<()> {
        let email = match message.event_type.as_str() {
            USER_REGISTERED_V1 => {
                let e: UserRegisteredV1 = parse(&message.payload)?;
                EmailMessage {
                    to: e.email,
                    subject: "Confirme seu e-mail".into(),
                    body: format!("Olá, {}! Seu código de verificação é: {}", e.name, e.verification_token),
                }
            }
            PASSWORD_RESET_REQUESTED_V1 => {
                let e: PasswordResetRequestedV1 = parse(&message.payload)?;
                EmailMessage {
                    to: e.email,
                    subject: "Redefinição de senha".into(),
                    body: format!(
                        "Use o código a seguir para redefinir sua senha (válido por 1 hora): {}",
                        e.reset_token
                    ),
                }
            }
            _ => return Ok(()),
        };

        // Idempotência: entrega duplicada não envia o e-mail de novo. Só marca depois de
        // enviar: se o envio falhar, a mensagem volta a ser tentada.
        if self.inbox.is_processed(message.id, self.name()).await? {
            return Ok(());
        }
        self.email.send(email).await.map_err(|e| AppError::internal("email.send_failed", e))?;
        Ok(self.inbox.mark_processed(message.id, self.name(), self.clock.now()).await?)
    }
}

fn parse<T: serde::de::DeserializeOwned>(payload: &str) -> AppResult<T> {
    serde_json::from_str(payload).map_err(|e| AppError::internal("outbox.invalid_payload", e.to_string()))
}
