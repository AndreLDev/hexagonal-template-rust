//! Configuração por variáveis de ambiente (ver `.env.example`).

use std::env;

use base64::Engine;
use kernel::TenantId;
use rand::RngCore;
use uuid::Uuid;
use web_common::JwtKeys;

pub struct AdminSeed {
    pub email: String,
    pub name: String,
    pub password: String,
}

pub struct Config {
    pub database_url: String,
    /// Dono do banco (Postgres): só para migrations e para preparar o usuário da aplicação.
    pub database_admin_url: Option<String>,
    /// Usuário de privilégio mínimo que a API usa no dia a dia (o do `DATABASE_URL`).
    #[cfg(feature = "postgres")]
    pub db_app_user: String,
    #[cfg(feature = "postgres")]
    pub db_app_password: Option<String>,
    /// Máximo de conexões por módulo (`DB_MAX_CONNECTIONS`, padrão 5).
    pub db_max_connections: u32,
    pub port: u16,
    pub tenant: TenantId,
    /// Segredo do JWT. Só o servidor precisa dele (o `migrate` não emite tokens).
    jwt_secret: Option<String>,
    pub admin: Option<AdminSeed>,
    /// Cadastro aberto (`OPEN_REGISTRATION`, padrão `true`). Em sistemas internos, `false`:
    /// só o administrador cria contas.
    pub open_registration: bool,
    /// Preparar o banco (migrations, papéis, admin inicial) ao subir o servidor.
    /// Em produção é `false`: quem prepara é o comando `migrate`, num contêiner à parte.
    pub setup_on_start: bool,
    /// Escrever o corpo dos e-mails no log (só em desenvolvimento: contém códigos de acesso).
    pub email_log_body: bool,
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn var_or(name: &str, default: &str) -> String {
    var(name).unwrap_or_else(|| default.to_string())
}

fn flag(name: &str, default: bool) -> bool {
    var(name).map_or(default, |v| v == "true" || v == "1")
}

/// Tenant da instalação quando a requisição não informa `X-Tenant-Id`.
const DEFAULT_TENANT: &str = "00000000-0000-0000-0000-000000000001";

impl Config {
    /// Chaves do JWT. Sem `JWT_SECRET`, usa um segredo aleatório (desenvolvimento).
    pub fn jwt_keys(&self) -> Result<JwtKeys, String> {
        match &self.jwt_secret {
            Some(secret) => JwtKeys::new(secret.as_bytes()),
            None => {
                tracing::warn!(
                    "JWT_SECRET não definido: usando um segredo aleatório (sessões caem ao reiniciar). Defina em produção!"
                );
                let mut bytes = [0u8; 48];
                rand::rngs::OsRng.fill_bytes(&mut bytes);
                JwtKeys::new(base64::engine::general_purpose::STANDARD.encode(bytes).as_bytes())
            }
        }
    }

    pub fn from_env() -> Result<Self, String> {
        let jwt_secret = var("JWT_SECRET");
        if let Some(secret) = &jwt_secret {
            JwtKeys::new(secret.as_bytes())?; // valida já na subida (tamanho mínimo)
        }
        let admin = match (var("ADMIN_EMAIL"), var("ADMIN_PASSWORD")) {
            (Some(email), Some(password)) => {
                Some(AdminSeed { email, password, name: var_or("ADMIN_NAME", "Administrador") })
            }
            _ => None,
        };
        let db_max_connections = var_or("DB_MAX_CONNECTIONS", "5")
            .parse()
            .ok()
            .filter(|n| (1..=100).contains(n))
            .ok_or("DB_MAX_CONNECTIONS inválido (de 1 a 100)")?;

        Ok(Self {
            database_url: var_or("DATABASE_URL", "sqlite://template.db"),
            database_admin_url: var("DATABASE_ADMIN_URL"),
            #[cfg(feature = "postgres")]
            db_app_user: var_or("DB_APP_USER", "template_app"),
            #[cfg(feature = "postgres")]
            db_app_password: var("DB_APP_PASSWORD"),
            db_max_connections,
            port: var_or("PORT", "8080").parse().map_err(|_| "PORT inválida".to_string())?,
            tenant: TenantId(
                Uuid::parse_str(&var_or("DEFAULT_TENANT_ID", DEFAULT_TENANT))
                    .map_err(|_| "DEFAULT_TENANT_ID inválido")?,
            ),
            jwt_secret,
            admin,
            open_registration: flag("OPEN_REGISTRATION", true),
            setup_on_start: flag("SETUP_ON_START", true),
            email_log_body: flag("EMAIL_LOG_BODY", false),
        })
    }
}
