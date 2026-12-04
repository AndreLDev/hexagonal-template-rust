//! Adapters SQL (sqlx) para PostgreSQL e SQLite.
//!
//! O SQL é o MESMO para os dois bancos (só SQL portável: `$n`, `ON CONFLICT`, `LOWER`,
//! `LIMIT/OFFSET`). Por isso a implementação é escrita uma única vez dentro de
//! [`sql_store!`] e instanciada para cada driver. Diferenças reais (tipos de coluna)
//! ficam nas migrations de cada banco (`migrations/<banco>`).

use users_application::ports::RepoError;

/// Traduz o erro do driver para o erro neutro do port (ADR-06: detalhe de banco
/// confinado no adapter).
fn map_err(err: sqlx::Error) -> RepoError {
    match &err {
        sqlx::Error::Database(db) if db.is_unique_violation() => RepoError::Duplicate,
        _ => RepoError::Storage(err.to_string()),
    }
}

fn corrupt(what: &str, value: &str) -> RepoError {
    RepoError::Storage(format!("valor inválido em {what}: {value}"))
}

const USER_COLUMNS: &str = "id, tenant_id, email, name, password_hash, status, created_at, email_verified_at, \
     last_login_at, failed_login_attempts, locked_until, deactivated_at, sessions_valid_after, version";

const OUTBOX_COLUMNS: &str = "id, tenant_id, event_type, payload, occurred_at, processed_at, attempts, last_error";

/// `format!` de SQL montado só com constantes do código (colunas, filtros fixos, tipos do
/// domínio). O sqlx 0.9 exige marcar SQL dinâmico como conferido (`AssertSqlSafe`):
/// valores que vêm do usuário nunca entram aqui, vão sempre por `.bind`.
macro_rules! trusted_sql {
    ($($arg:tt)*) => {
        sqlx::AssertSqlSafe(format!($($arg)*))
    };
}

macro_rules! sql_store {
    ($store:ident, $db:ty, $pool:ty, $row:ty, $migrations:literal) => {
        pub struct $store {
            pool: $pool,
        }

        impl $store {
            pub fn pool(&self) -> &$pool {
                &self.pool
            }

            fn user_from_row(row: &$row) -> RepoResult<UserState> {
                let email: String = row.try_get("email").map_err(map_err)?;
                let status: String = row.try_get("status").map_err(map_err)?;
                Ok(UserState {
                    id: UserId(row.try_get("id").map_err(map_err)?),
                    tenant_id: TenantId(row.try_get("tenant_id").map_err(map_err)?),
                    email: Email::parse(&email).map_err(|_| corrupt("email", &email))?,
                    name: row.try_get("name").map_err(map_err)?,
                    password_hash: PasswordHash(row.try_get("password_hash").map_err(map_err)?),
                    status: UserStatus::parse(&status).ok_or_else(|| corrupt("status", &status))?,
                    created_at: row.try_get("created_at").map_err(map_err)?,
                    email_verified_at: row.try_get("email_verified_at").map_err(map_err)?,
                    last_login_at: row.try_get("last_login_at").map_err(map_err)?,
                    failed_login_attempts: row.try_get("failed_login_attempts").map_err(map_err)?,
                    locked_until: row.try_get("locked_until").map_err(map_err)?,
                    deactivated_at: row.try_get("deactivated_at").map_err(map_err)?,
                    sessions_valid_after: row.try_get("sessions_valid_after").map_err(map_err)?,
                    roles: Vec::new(),
                    tokens: Vec::new(),
                    version: row.try_get("version").map_err(map_err)?,
                })
            }

            fn token_from_row(row: &$row) -> RepoResult<UserToken> {
                let purpose: String = row.try_get("purpose").map_err(map_err)?;
                Ok(UserToken {
                    id: row.try_get("id").map_err(map_err)?,
                    purpose: TokenPurpose::parse(&purpose).ok_or_else(|| corrupt("purpose", &purpose))?,
                    token_hash: row.try_get("token_hash").map_err(map_err)?,
                    created_at: row.try_get("created_at").map_err(map_err)?,
                    expires_at: row.try_get("expires_at").map_err(map_err)?,
                    used_at: row.try_get("used_at").map_err(map_err)?,
                })
            }

            fn role_from_row(row: &$row) -> RepoResult<RoleState> {
                Ok(RoleState {
                    id: RoleId(row.try_get("id").map_err(map_err)?),
                    tenant_id: TenantId(row.try_get("tenant_id").map_err(map_err)?),
                    name: row.try_get("name").map_err(map_err)?,
                    description: row.try_get("description").map_err(map_err)?,
                    created_at: row.try_get("created_at").map_err(map_err)?,
                    version: row.try_get("version").map_err(map_err)?,
                })
            }

            fn outbox_from_row(row: &$row) -> RepoResult<OutboxMessage> {
                Ok(OutboxMessage {
                    id: row.try_get("id").map_err(map_err)?,
                    tenant_id: TenantId(row.try_get("tenant_id").map_err(map_err)?),
                    event_type: row.try_get("event_type").map_err(map_err)?,
                    payload: row.try_get("payload").map_err(map_err)?,
                    occurred_at: row.try_get("occurred_at").map_err(map_err)?,
                    processed_at: row.try_get("processed_at").map_err(map_err)?,
                    attempts: row.try_get("attempts").map_err(map_err)?,
                    last_error: row.try_get("last_error").map_err(map_err)?,
                })
            }

            /// Carrega o agregado: usuário + papéis + tokens ainda não usados.
            async fn load_user(&self, row: Option<$row>) -> RepoResult<Option<User>> {
                let Some(row) = row else { return Ok(None) };
                let mut state = Self::user_from_row(&row)?;

                state.roles = sqlx::query("SELECT role_id, assigned_at FROM users_user_role WHERE user_id = $1 ORDER BY assigned_at")
                    .bind(state.id.0)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(|r| Ok(UserRole { role_id: RoleId(r.try_get("role_id").map_err(map_err)?), assigned_at: r.try_get("assigned_at").map_err(map_err)? }))
                    .collect::<RepoResult<_>>()?;

                state.tokens = sqlx::query("SELECT * FROM users_user_token WHERE user_id = $1 AND used_at IS NULL")
                    .bind(state.id.0)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(Self::token_from_row)
                    .collect::<RepoResult<_>>()?;

                Ok(Some(User::from_state(state)))
            }

            async fn insert_user_rows(tx: &mut sqlx::Transaction<'_, $db>, s: &UserState, new_version: i64) -> RepoResult<()> {
                sqlx::query(trusted_sql!("INSERT INTO users_user ({USER_COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)"))
                    .bind(s.id.0)
                    .bind(s.tenant_id.0)
                    .bind(s.email.as_str())
                    .bind(&s.name)
                    .bind(&s.password_hash.0)
                    .bind(s.status.as_str())
                    .bind(s.created_at)
                    .bind(s.email_verified_at)
                    .bind(s.last_login_at)
                    .bind(s.failed_login_attempts)
                    .bind(s.locked_until)
                    .bind(s.deactivated_at)
                    .bind(s.sessions_valid_after)
                    .bind(new_version)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            async fn write_children(tx: &mut sqlx::Transaction<'_, $db>, s: &UserState) -> RepoResult<()> {
                for role in &s.roles {
                    sqlx::query("INSERT INTO users_user_role (user_id, role_id, assigned_at) VALUES ($1, $2, $3)")
                        .bind(s.id.0)
                        .bind(role.role_id.0)
                        .bind(role.assigned_at)
                        .execute(&mut **tx)
                        .await
                        .map_err(map_err)?;
                }
                for t in &s.tokens {
                    sqlx::query(
                        "INSERT INTO users_user_token (id, user_id, purpose, token_hash, created_at, expires_at, used_at) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7) \
                         ON CONFLICT (id) DO UPDATE SET used_at = excluded.used_at",
                    )
                    .bind(t.id)
                    .bind(s.id.0)
                    .bind(t.purpose.as_str())
                    .bind(&t.token_hash)
                    .bind(t.created_at)
                    .bind(t.expires_at)
                    .bind(t.used_at)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_err)?;
                }
                Ok(())
            }

            async fn insert_outbox(tx: &mut sqlx::Transaction<'_, $db>, m: &OutboxMessage) -> RepoResult<()> {
                sqlx::query(trusted_sql!("INSERT INTO infra_outbox ({OUTBOX_COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"))
                    .bind(m.id)
                    .bind(m.tenant_id.0)
                    .bind(&m.event_type)
                    .bind(&m.payload)
                    .bind(m.occurred_at)
                    .bind(m.processed_at)
                    .bind(m.attempts)
                    .bind(&m.last_error)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            async fn insert_role(tx: &mut sqlx::Transaction<'_, $db>, r: &RoleState) -> RepoResult<()> {
                sqlx::query("INSERT INTO users_role (id, tenant_id, name, description, created_at, version) VALUES ($1, $2, $3, $4, $5, $6)")
                    .bind(r.id.0)
                    .bind(r.tenant_id.0)
                    .bind(&r.name)
                    .bind(&r.description)
                    .bind(r.created_at)
                    .bind(r.version)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            fn push_user_filters(qb: &mut QueryBuilder<$db>, tenant: TenantId, filter: &UserListFilter) {
                qb.push(" WHERE tenant_id = ").push_bind(tenant.0);
                if let Some(status) = filter.status {
                    qb.push(" AND status = ").push_bind(status.as_str());
                }
                if let Some(term) = &filter.search {
                    // LOWER nos dois lados: mesma semântica em qualquer banco.
                    let pattern = format!("%{term}%");
                    qb.push(" AND (LOWER(name) LIKE ").push_bind(pattern.clone()).push(" OR email LIKE ").push_bind(pattern).push(")");
                }
            }
        }

        #[async_trait]
        impl UserRepository for $store {
            async fn get(&self, tenant: TenantId, id: UserId) -> RepoResult<Option<User>> {
                let row = sqlx::query(trusted_sql!("SELECT {USER_COLUMNS} FROM users_user WHERE tenant_id = $1 AND id = $2"))
                    .bind(tenant.0)
                    .bind(id.0)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(map_err)?;
                self.load_user(row).await
            }

            async fn get_by_email(&self, tenant: TenantId, email: &Email) -> RepoResult<Option<User>> {
                let row = sqlx::query(trusted_sql!("SELECT {USER_COLUMNS} FROM users_user WHERE tenant_id = $1 AND email = $2"))
                    .bind(tenant.0)
                    .bind(email.as_str())
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(map_err)?;
                self.load_user(row).await
            }

            async fn email_exists(&self, tenant: TenantId, email: &Email) -> RepoResult<bool> {
                let row = sqlx::query("SELECT 1 AS found FROM users_user WHERE tenant_id = $1 AND email = $2")
                    .bind(tenant.0)
                    .bind(email.as_str())
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(map_err)?;
                Ok(row.is_some())
            }

            async fn save(&self, user: &mut User, outbox: Vec<OutboxMessage>) -> RepoResult<()> {
                let s = user.state();
                let new_version = s.version + 1;
                let mut tx = self.pool.begin().await.map_err(map_err)?;

                if s.version == 0 {
                    Self::insert_user_rows(&mut tx, s, new_version).await?;
                } else {
                    let updated = sqlx::query(
                        "UPDATE users_user SET name = $1, password_hash = $2, status = $3, email_verified_at = $4, \
                         last_login_at = $5, failed_login_attempts = $6, locked_until = $7, deactivated_at = $8, \
                         sessions_valid_after = $9, version = $10 WHERE id = $11 AND tenant_id = $12 AND version = $13",
                    )
                    .bind(&s.name)
                    .bind(&s.password_hash.0)
                    .bind(s.status.as_str())
                    .bind(s.email_verified_at)
                    .bind(s.last_login_at)
                    .bind(s.failed_login_attempts)
                    .bind(s.locked_until)
                    .bind(s.deactivated_at)
                    .bind(s.sessions_valid_after)
                    .bind(new_version)
                    .bind(s.id.0)
                    .bind(s.tenant_id.0)
                    .bind(s.version)
                    .execute(&mut *tx)
                    .await
                    .map_err(map_err)?;
                    // 0 linhas: outro escritor mudou a versão → conflito (concorrência otimista).
                    if updated.rows_affected() == 0 {
                        return Err(RepoError::Conflict);
                    }
                    sqlx::query("DELETE FROM users_user_role WHERE user_id = $1")
                        .bind(s.id.0)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_err)?;
                }

                Self::write_children(&mut tx, s).await?;
                for message in &outbox {
                    Self::insert_outbox(&mut tx, message).await?;
                }
                tx.commit().await.map_err(map_err)?;

                user.mark_persisted(new_version);
                Ok(())
            }
        }

        #[async_trait]
        impl RoleRepository for $store {
            async fn get(&self, tenant: TenantId, id: RoleId) -> RepoResult<Option<Role>> {
                let row = sqlx::query("SELECT * FROM users_role WHERE tenant_id = $1 AND id = $2")
                    .bind(tenant.0)
                    .bind(id.0)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(map_err)?;
                row.map(|r| Self::role_from_row(&r).map(Role::from_state)).transpose()
            }

            async fn name_exists(&self, tenant: TenantId, name: &str) -> RepoResult<bool> {
                let row = sqlx::query("SELECT 1 AS found FROM users_role WHERE tenant_id = $1 AND name = $2")
                    .bind(tenant.0)
                    .bind(name)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(map_err)?;
                Ok(row.is_some())
            }

            async fn insert(&self, role: &mut Role) -> RepoResult<()> {
                let state = RoleState { version: 1, ..role.state().clone() };
                let mut tx = self.pool.begin().await.map_err(map_err)?;
                Self::insert_role(&mut tx, &state).await?;
                tx.commit().await.map_err(map_err)?;
                role.mark_persisted(1);
                Ok(())
            }
        }

        #[async_trait]
        impl UserQueries for $store {
            async fn get_user(&self, tenant: TenantId, id: Uuid) -> RepoResult<Option<UserDto>> {
                let row = sqlx::query(trusted_sql!("SELECT {USER_COLUMNS} FROM users_user WHERE tenant_id = $1 AND id = $2"))
                    .bind(tenant.0)
                    .bind(id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(map_err)?;
                let Some(row) = row else { return Ok(None) };
                let u = Self::user_from_row(&row)?;

                let roles = sqlx::query(
                    "SELECT r.name FROM users_user_role ur JOIN users_role r ON r.id = ur.role_id \
                     WHERE ur.user_id = $1 ORDER BY r.name",
                )
                .bind(id)
                .fetch_all(&self.pool)
                .await
                .map_err(map_err)?
                .iter()
                .map(|r| r.try_get::<String, _>("name").map_err(map_err))
                .collect::<RepoResult<Vec<_>>>()?;

                Ok(Some(UserDto {
                    id: u.id.0,
                    email: u.email.as_str().to_string(),
                    name: u.name,
                    status: u.status.as_str().to_string(),
                    created_at: u.created_at,
                    email_verified_at: u.email_verified_at,
                    last_login_at: u.last_login_at,
                    locked_until: u.locked_until,
                    deactivated_at: u.deactivated_at,
                    roles,
                    version: u.version,
                }))
            }

            async fn list_users(&self, tenant: TenantId, filter: &UserListFilter) -> RepoResult<Paged<UserSummaryDto>> {
                let mut count = QueryBuilder::<$db>::new("SELECT COUNT(*) AS total FROM users_user");
                Self::push_user_filters(&mut count, tenant, filter);
                let total: i64 = count.build().fetch_one(&self.pool).await.map_err(map_err)?.try_get("total").map_err(map_err)?;

                let mut page = QueryBuilder::<$db>::new(format!("SELECT {USER_COLUMNS} FROM users_user"));
                Self::push_user_filters(&mut page, tenant, filter);
                page.push(" ORDER BY name, email LIMIT ")
                    .push_bind(i64::from(filter.page_size))
                    .push(" OFFSET ")
                    .push_bind(filter.offset() as i64);

                let users = page
                    .build()
                    .fetch_all(&self.pool)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(Self::user_from_row)
                    .collect::<RepoResult<Vec<_>>>()?;

                // Papéis da página inteira numa consulta só (nada de uma por usuário).
                let mut roles_by_user: std::collections::HashMap<Uuid, Vec<String>> = std::collections::HashMap::new();
                if !users.is_empty() {
                    let mut q = QueryBuilder::<$db>::new(
                        "SELECT ur.user_id, r.name FROM users_user_role ur JOIN users_role r ON r.id = ur.role_id WHERE ur.user_id IN (",
                    );
                    let mut ids = q.separated(", ");
                    for u in &users {
                        ids.push_bind(u.id.0);
                    }
                    q.push(") ORDER BY r.name");
                    for row in q.build().fetch_all(&self.pool).await.map_err(map_err)? {
                        let user: Uuid = row.try_get("user_id").map_err(map_err)?;
                        roles_by_user.entry(user).or_default().push(row.try_get("name").map_err(map_err)?);
                    }
                }

                let items = users
                    .into_iter()
                    .map(|u| UserSummaryDto {
                        roles: roles_by_user.remove(&u.id.0).unwrap_or_default(),
                        id: u.id.0,
                        email: u.email.as_str().to_string(),
                        name: u.name,
                        status: u.status.as_str().to_string(),
                        created_at: u.created_at,
                        last_login_at: u.last_login_at,
                    })
                    .collect();

                Ok(Paged { items, page: filter.page, page_size: filter.page_size, total: total as u64 })
            }

            async fn list_roles(&self, tenant: TenantId) -> RepoResult<Vec<RoleDto>> {
                sqlx::query("SELECT * FROM users_role WHERE tenant_id = $1 ORDER BY name")
                    .bind(tenant.0)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(|row| Self::role_from_row(row).map(|r| RoleDto { id: r.id.0, name: r.name, description: r.description }))
                    .collect()
            }
        }

        #[async_trait]
        impl OutboxStore for $store {
            async fn fetch_pending(&self, limit: u32, max_attempts: i32) -> RepoResult<Vec<OutboxMessage>> {
                sqlx::query(trusted_sql!(
                    "SELECT {OUTBOX_COLUMNS} FROM infra_outbox WHERE processed_at IS NULL AND attempts < $1 ORDER BY occurred_at LIMIT $2"
                ))
                .bind(max_attempts)
                .bind(i64::from(limit))
                .fetch_all(&self.pool)
                .await
                .map_err(map_err)?
                .iter()
                .map(Self::outbox_from_row)
                .collect()
            }

            async fn mark_processed(&self, id: Uuid, at: Timestamp) -> RepoResult<()> {
                sqlx::query("UPDATE infra_outbox SET processed_at = $1, last_error = NULL WHERE id = $2")
                    .bind(at)
                    .bind(id)
                    .execute(&self.pool)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            async fn mark_failed(&self, id: Uuid, error: &str) -> RepoResult<()> {
                let error: String = error.chars().take(2000).collect();
                sqlx::query("UPDATE infra_outbox SET attempts = attempts + 1, last_error = $1 WHERE id = $2")
                    .bind(error)
                    .bind(id)
                    .execute(&self.pool)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }
        }

        #[async_trait]
        impl Inbox for $store {
            async fn is_processed(&self, message_id: Uuid, consumer: &str) -> RepoResult<bool> {
                let row = sqlx::query("SELECT 1 AS found FROM infra_inbox WHERE message_id = $1 AND consumer = $2")
                    .bind(message_id)
                    .bind(consumer)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(map_err)?;
                Ok(row.is_some())
            }

            async fn mark_processed(&self, message_id: Uuid, consumer: &str, at: Timestamp) -> RepoResult<()> {
                sqlx::query(
                    "INSERT INTO infra_inbox (message_id, consumer, processed_at) VALUES ($1, $2, $3) \
                     ON CONFLICT (message_id, consumer) DO NOTHING",
                )
                .bind(message_id)
                .bind(consumer)
                .bind(at)
                .execute(&self.pool)
                .await
                .map_err(map_err)?;
                Ok(())
            }
        }

        #[async_trait]
        impl SnapshotStore for $store {
            async fn migrate(&self) -> RepoResult<()> {
                let mut migrator = sqlx::migrate!($migrations);
                // Convive com as migrations de outros contextos (módulos) no mesmo banco.
                migrator.set_ignore_missing(true);
                migrator.run(&self.pool).await.map_err(|e| RepoError::Storage(e.to_string()))
            }

            async fn export(&self) -> RepoResult<Snapshot> {
                let roles = sqlx::query("SELECT * FROM users_role")
                    .fetch_all(&self.pool)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(Self::role_from_row)
                    .collect::<RepoResult<Vec<_>>>()?;

                let mut users: HashMap<Uuid, UserState> = HashMap::new();
                for row in sqlx::query(trusted_sql!("SELECT {USER_COLUMNS} FROM users_user")).fetch_all(&self.pool).await.map_err(map_err)? {
                    let u = Self::user_from_row(&row)?;
                    users.insert(u.id.0, u);
                }
                for row in sqlx::query("SELECT * FROM users_user_role").fetch_all(&self.pool).await.map_err(map_err)? {
                    let user_id: Uuid = row.try_get("user_id").map_err(map_err)?;
                    if let Some(u) = users.get_mut(&user_id) {
                        u.roles.push(UserRole { role_id: RoleId(row.try_get("role_id").map_err(map_err)?), assigned_at: row.try_get("assigned_at").map_err(map_err)? });
                    }
                }
                for row in sqlx::query("SELECT * FROM users_user_token").fetch_all(&self.pool).await.map_err(map_err)? {
                    let user_id: Uuid = row.try_get("user_id").map_err(map_err)?;
                    if let Some(u) = users.get_mut(&user_id) {
                        u.tokens.push(Self::token_from_row(&row)?);
                    }
                }

                let outbox = sqlx::query(trusted_sql!("SELECT {OUTBOX_COLUMNS} FROM infra_outbox"))
                    .fetch_all(&self.pool)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(Self::outbox_from_row)
                    .collect::<RepoResult<Vec<_>>>()?;

                let inbox = sqlx::query("SELECT * FROM infra_inbox")
                    .fetch_all(&self.pool)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(|r| {
                        Ok(InboxRow {
                            message_id: r.try_get("message_id").map_err(map_err)?,
                            consumer: r.try_get("consumer").map_err(map_err)?,
                            processed_at: r.try_get("processed_at").map_err(map_err)?,
                        })
                    })
                    .collect::<RepoResult<Vec<_>>>()?;

                Ok(Snapshot { format_version: Snapshot::FORMAT_VERSION, roles, users: users.into_values().collect(), outbox, inbox })
            }

            async fn import(&self, snapshot: &Snapshot) -> RepoResult<()> {
                // Uma transação: ou entra tudo, ou nada (ordem respeita as FKs).
                let mut tx = self.pool.begin().await.map_err(map_err)?;
                for role in &snapshot.roles {
                    Self::insert_role(&mut tx, role).await?;
                }
                for user in &snapshot.users {
                    Self::insert_user_rows(&mut tx, user, user.version).await?;
                    Self::write_children(&mut tx, user).await?;
                }
                for message in &snapshot.outbox {
                    Self::insert_outbox(&mut tx, message).await?;
                }
                for row in &snapshot.inbox {
                    sqlx::query("INSERT INTO infra_inbox (message_id, consumer, processed_at) VALUES ($1, $2, $3)")
                        .bind(row.message_id)
                        .bind(&row.consumer)
                        .bind(row.processed_at)
                        .execute(&mut *tx)
                        .await
                        .map_err(map_err)?;
                }
                tx.commit().await.map_err(map_err)
            }
        }
    };
}

#[allow(unused_imports)]
mod prelude {
    pub use async_trait::async_trait;
    pub use kernel::{Paged, TenantId, Timestamp};
    pub use sqlx::{QueryBuilder, Row};
    pub use users_application::dto::{RoleDto, UserDto, UserListFilter, UserSummaryDto};
    pub use users_application::ports::{
        Inbox, OutboxMessage, OutboxStore, RepoError, RepoResult, RoleRepository, UserQueries, UserRepository,
    };
    pub use users_domain::{Email, Role, RoleId, RoleState, User, UserId, UserRole, UserState, UserToken};
    pub use uuid::Uuid;

    pub use crate::SnapshotStore;
    pub use crate::snapshot::{InboxRow, Snapshot};
}

#[cfg(feature = "postgres")]
mod postgres {
    use std::collections::HashMap;

    use super::prelude::*;
    use super::{OUTBOX_COLUMNS, USER_COLUMNS, corrupt, map_err};
    use users_domain::{PasswordHash, TokenPurpose, UserStatus};

    sql_store!(PgStore, sqlx::Postgres, sqlx::PgPool, sqlx::postgres::PgRow, "./migrations/postgres");

    impl PgStore {
        pub async fn connect(url: &str, pool: crate::PoolConfig) -> Result<Self, String> {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(pool.max_connections)
                .connect(url)
                .await
                .map_err(|e| format!("falha ao conectar no Postgres: {e}"))?;
            Ok(Self { pool })
        }
    }
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use std::collections::HashMap;
    use std::str::FromStr;

    use super::prelude::*;
    use super::{OUTBOX_COLUMNS, USER_COLUMNS, corrupt, map_err};
    use users_domain::{PasswordHash, TokenPurpose, UserStatus};

    sql_store!(SqliteStore, sqlx::Sqlite, sqlx::SqlitePool, sqlx::sqlite::SqliteRow, "./migrations/sqlite");

    impl SqliteStore {
        pub async fn connect(url: &str, pool: crate::PoolConfig) -> Result<Self, String> {
            let options = sqlx::sqlite::SqliteConnectOptions::from_str(url)
                .map_err(|e| format!("URL SQLite inválida: {e}"))?
                .create_if_missing(true)
                .foreign_keys(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .busy_timeout(std::time::Duration::from_secs(10));
            let pool = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(pool.max_connections)
                .connect_with(options)
                .await
                .map_err(|e| format!("falha ao abrir SQLite: {e}"))?;
            Ok(Self { pool })
        }
    }
}

#[cfg(feature = "postgres")]
pub use postgres::PgStore;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteStore;
