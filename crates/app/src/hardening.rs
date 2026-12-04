//! Endurecimento do Postgres: a API roda com um usuário de **privilégio mínimo**.
//!
//! O usuário dono do banco (o do `POSTGRES_USER`, superusuário na imagem oficial) só é
//! usado na subida, para aplicar as migrations e (re)criar o usuário da aplicação. Em
//! funcionamento a API usa o usuário da aplicação, que:
//! - não é superusuário, não cria bancos nem papéis;
//! - não cria nem altera tabelas (não consegue `DROP TABLE`, `ALTER`, `CREATE`);
//! - só lê e escreve dados (`SELECT/INSERT/UPDATE/DELETE`);
//! - **não apaga nem altera** as tabelas de histórico (`APPEND_ONLY`) e não esvazia tabelas
//!   (`TRUNCATE`);
//! - não mexe no controle de migrations.
//!
//! Assim, mesmo que alguém explore uma falha na API, não consegue apagar o banco nem
//! reescrever o histórico.

/// Tabelas de histórico: a API só insere e lê. Nem uma falha explorada na API consegue
/// reescrever o passado. Ao criar um livro-razão (movimentos, lançamentos, auditoria),
/// acrescente aqui — e confira que o SQL do adapter nunca faz `UPDATE`/`DELETE` nela.
#[cfg(feature = "postgres")]
const APPEND_ONLY: &[&str] = &["infra_inbox"];

#[cfg(feature = "postgres")]
pub async fn provision_app_role(admin_url: &str, role: &str, password: &str) -> Result<(), String> {
    use sqlx::Executor;

    let valid_role = !role.is_empty()
        && role.len() <= 40
        && role.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !role.starts_with(|c: char| c.is_ascii_digit());
    if !valid_role {
        return Err("DB_APP_USER inválido (use letras minúsculas, números e _)".into());
    }
    if password.len() < 16 || password.contains('\0') {
        return Err("DB_APP_PASSWORD precisa de 16+ caracteres".into());
    }
    // Identificador validado acima; a senha vira literal SQL com aspas escapadas
    // (CREATE/ALTER ROLE não aceitam parâmetros).
    let pass = password.replace('\'', "''");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(admin_url)
        .await
        .map_err(|e| format!("conexão de administração do banco: {e}"))?;
    let statements = [
        format!(
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{role}') THEN CREATE ROLE {role} LOGIN; END IF; END $$"
        ),
        format!(
            "ALTER ROLE {role} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 40 PASSWORD '{pass}'"
        ),
        "REVOKE ALL ON SCHEMA public FROM PUBLIC".into(),
        format!("REVOKE CREATE ON SCHEMA public FROM {role}"),
        format!("GRANT USAGE ON SCHEMA public TO {role}"),
        format!("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {role}"),
        format!("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {role}"),
        format!("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {role}"),
        // Ninguém esvazia tabela inteira pela API.
        format!("REVOKE TRUNCATE ON ALL TABLES IN SCHEMA public FROM {role}"),
        // Histórico: só inserir e ler (ver `APPEND_ONLY`).
        format!("REVOKE UPDATE, DELETE ON {} FROM {role}", APPEND_ONLY.join(", ")),
        format!("REVOKE ALL ON _sqlx_migrations FROM {role}"),
        // Tempo máximo de consulta e de transação parada: evita travar o banco.
        format!("ALTER ROLE {role} SET statement_timeout = '15s'"),
        format!("ALTER ROLE {role} SET idle_in_transaction_session_timeout = '30s'"),
    ];
    for sql in &statements {
        // Montado só com o papel validado e a senha escapada (acima): conferido.
        pool.execute(sqlx::AssertSqlSafe(sql.as_str())).await.map_err(|e| {
            // Não loga a senha: só diz qual passo falhou.
            let step = sql.split_whitespace().take(3).collect::<Vec<_>>().join(" ");
            format!("preparar usuário da aplicação ({step}): {e}")
        })?;
    }
    pool.close().await;
    Ok(())
}

/// Avisa se a API está rodando como superusuário (configuração insegura).
#[cfg(feature = "postgres")]
pub async fn warn_if_superuser(url: &str) {
    let Ok(pool) = sqlx::postgres::PgPoolOptions::new().max_connections(1).connect(url).await else { return };
    let row: Result<(bool,), _> =
        sqlx::query_as("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetch_one(&pool).await;
    if matches!(row, Ok((true,))) {
        tracing::warn!(
            "A API está usando um SUPERUSUÁRIO do Postgres. Defina DATABASE_ADMIN_URL e DB_APP_PASSWORD para rodar com privilégio mínimo."
        );
    }
    pool.close().await;
}
