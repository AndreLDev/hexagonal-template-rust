//! Composition root: liga ports a adapters, prepara o banco e sobe o servidor.
//! Toda a configuração vem de variáveis de ambiente (ver `.env.example`).
//!
//! Dois modos:
//! - `template-api` (ou `template-api serve`): atende HTTP. Em produção roda SÓ com o usuário
//!   de privilégio mínimo do banco (`DATABASE_URL`) e `SETUP_ON_START=false`;
//! - `template-api migrate`: prepara o banco e sai — migrations com o dono do banco
//!   (`DATABASE_ADMIN_URL`), usuário de privilégio mínimo, papéis e administrador inicial.
//!   No compose roda num contêiner próprio, antes da API: a senha do dono do banco nunca
//!   fica no processo que atende a internet.

mod config;
mod hardening;
mod session;

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::DefaultBodyLimit;
use axum::{Extension, Json, Router, middleware, routing::get};
use kernel::{Clock, roles};
use users_application::outbox::{EmailNotifications, OutboxDispatcher};
use users_application::{Requester, UsersService};
use users_infra::PoolConfig;
use users_infra::system::{LoggingEmailSender, Pbkdf2Hasher, RandomTokens, SystemClock, UuidV7};
use web_common::{DefaultTenant, Sessions, security};

type AnyResult<T> = Result<T, Box<dyn Error>>;

/// Serviços e armazenamentos montados a partir da configuração.
struct App {
    users: Arc<UsersService>,
    users_store: Arc<dyn users_infra::Store>,
    clock: Arc<dyn Clock>,
}

#[tokio::main]
async fn main() -> AnyResult<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = config::Config::from_env()?;
    match std::env::args().nth(1).as_deref() {
        Some("migrate") => {
            setup(&cfg).await?;
            tracing::info!("banco preparado");
            Ok(())
        }
        None | Some("serve") => {
            if cfg.setup_on_start {
                setup(&cfg).await?;
            }
            serve(&cfg).await
        }
        Some(other) => Err(format!("comando desconhecido: {other} (use `serve` ou `migrate`)").into()),
    }
}

/// Prepara o banco: migrations, usuário de privilégio mínimo, papéis e administrador inicial.
/// Idempotente: pode rodar a cada deploy.
async fn setup(cfg: &config::Config) -> AnyResult<()> {
    prepare_database(cfg).await?;
    let app = build(cfg).await?;
    let system = Requester::system();
    for role in roles::BUILT_IN {
        let create = users_application::Commands::CreateRole { name: role.into(), description: None };
        if let Err(err) = app.users.create_role(&system, cfg.tenant, create).await
            && err.code != "role.name_in_use"
        {
            return Err(err.message.into());
        }
    }
    if let Some(admin) = &cfg.admin {
        app.users.create_member(&system, cfg.tenant, &admin.email, &admin.name, &admin.password, roles::ADMIN).await?;
        tracing::info!(email = %admin.email, "administrador garantido");
    }
    Ok(())
}

/// Aplica as migrations. Com `DATABASE_ADMIN_URL` (Postgres), usa o dono do banco e prepara o
/// usuário de privilégio mínimo do `DATABASE_URL`; sem ela (SQLite/desenvolvimento), migra
/// com o próprio `DATABASE_URL`.
async fn prepare_database(cfg: &config::Config) -> AnyResult<()> {
    let single = PoolConfig { max_connections: 1 };
    let Some(admin_url) = cfg.database_admin_url.as_deref() else {
        #[cfg(feature = "postgres")]
        if cfg.database_url.starts_with("postgres") {
            hardening::warn_if_superuser(&cfg.database_url).await;
        }
        users_infra::open_with(&cfg.database_url, single).await?.migrate().await.map_err(|e| e.to_string())?;
        return Ok(());
    };
    users_infra::open_with(admin_url, single).await?.migrate().await.map_err(|e| e.to_string())?;
    #[cfg(feature = "postgres")]
    if let Some(password) = cfg.db_app_password.as_deref() {
        hardening::provision_app_role(admin_url, &cfg.db_app_user, password).await?;
        tracing::info!(user = %cfg.db_app_user, "usuário do banco com privilégio mínimo pronto");
    }
    Ok(())
}

/// Liga ports a adapters, sempre com o `DATABASE_URL` do dia a dia.
/// Trocar um adapter = mudar UMA linha aqui.
async fn build(cfg: &config::Config) -> AnyResult<App> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let pool = PoolConfig { max_connections: cfg.db_max_connections };
    let users_store = users_infra::open_with(&cfg.database_url, pool).await?;
    let users = Arc::new(UsersService {
        users: users_store.clone(),
        roles: users_store.clone(),
        queries: users_store.clone(),
        hasher: Arc::new(Pbkdf2Hasher::default()),
        tokens: Arc::new(RandomTokens),
        clock: clock.clone(),
        ids: Arc::new(UuidV7),
    });
    Ok(App { users, users_store, clock })
}

async fn serve(cfg: &config::Config) -> AnyResult<()> {
    let app = build(cfg).await?;
    spawn_jobs(&app, cfg.email_log_body);

    let sessions = Sessions(Arc::new(session::UsersSessionGuard::new(app.users.clone())));
    // Cada adapter diz quais rotas dele são sensíveis; a proteção é genérica.
    // Módulo novo: `novo_http::route_policy(users_http::route_policy(...))`.
    let policy = users_http::route_policy(security::RoutePolicy::default());
    let router = Router::new()
        .route("/health", get(|| async { Json(serde_json_ok()) }))
        .merge(users_http::router(
            app.users.clone(),
            users_http::RouterOptions { open_registration: cfg.open_registration },
        ))
        .layer(Extension(DefaultTenant(cfg.tenant)))
        .layer(Extension(cfg.jwt_keys()?))
        .layer(Extension(sessions))
        // Proteções (a última camada roda primeiro): cabeçalhos, limite por IP, tempo e tamanho.
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(middleware::from_fn_with_state(Arc::new(policy.clone()), security::timeout))
        .layer(middleware::from_fn_with_state(
            security::RateLimiter::start(security::Limits::default(), policy),
            security::rate_limit,
        ))
        .layer(middleware::from_fn(security::security_headers));

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", cfg.port)).await?;
    tracing::info!(addr = %listener.local_addr()?, "API no ar");
    axum::serve(listener, router).with_graceful_shutdown(shutdown_signal()).await?;
    Ok(())
}

/// Jobs em segundo plano: entrega do outbox (e-mails).
fn spawn_jobs(app: &App, email_log_body: bool) {
    let dispatcher = OutboxDispatcher::new(
        app.users_store.clone(),
        vec![Arc::new(EmailNotifications {
            email: Arc::new(LoggingEmailSender { log_body: email_log_body }),
            inbox: app.users_store.clone(),
            clock: app.clock.clone(),
        })],
        app.clock.clone(),
    );
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            if let Err(err) = dispatcher.dispatch_pending(50).await {
                tracing::error!(%err, "erro ao processar o outbox");
            }
        }
    });
}

/// Encerra com Ctrl+C ou SIGTERM (enviado pelo `docker stop`).
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("encerrando a API");
}

fn serde_json_ok() -> std::collections::BTreeMap<&'static str, &'static str> {
    std::collections::BTreeMap::from([("status", "ok")])
}
