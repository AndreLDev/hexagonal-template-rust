//! Composition root: liga ports a adapters e sobe a aplicação.
//!
//! Variáveis de ambiente:
//! - `DATABASE_URL` (padrão `sqlite://template.db`) — `memory:`, `sqlite://...`, `postgres://...`
//! - `PORT` (padrão 3000)
//! - `RUST_LOG` (padrão `info`)

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use kernel::Clock;
use users_application::UsersService;
use users_application::outbox::{EmailNotifications, OutboxDispatcher};
use users_infra::system::{LoggingEmailSender, Pbkdf2Hasher, RandomTokens, SystemClock, UuidV7};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://template.db".into());
    let store = users_infra::open(&database_url).await?;
    store.migrate().await.map_err(|e| e.to_string())?;

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);

    // Ports → adapters. Trocar um adapter = mudar UMA linha aqui.
    let service = Arc::new(UsersService {
        users: store.clone(),
        roles: store.clone(),
        queries: store.clone(),
        hasher: Arc::new(Pbkdf2Hasher::default()),
        tokens: Arc::new(RandomTokens),
        clock: clock.clone(),
        ids: Arc::new(UuidV7),
    });

    let dispatcher = OutboxDispatcher::new(
        store.clone(),
        vec![Arc::new(EmailNotifications {
            email: Arc::new(LoggingEmailSender),
            inbox: store.clone(),
            clock: clock.clone(),
        })],
        clock,
    );
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            if let Err(err) = dispatcher.dispatch_pending(50).await {
                tracing::error!(%err, "erro ao processar o outbox");
            }
        }
    });

    let port = std::env::var("PORT").unwrap_or_else(|_| "3000".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    tracing::info!(addr = %listener.local_addr()?, "servidor no ar");
    axum::serve(listener, users_http::router(service))
        .with_graceful_shutdown(async {
            tokio::signal::ctrl_c().await.ok();
        })
        .await?;
    Ok(())
}
