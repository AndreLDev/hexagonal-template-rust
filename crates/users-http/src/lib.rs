//! Adapter primário HTTP de Usuários. Só traduz HTTP ↔ casos de uso e emite o JWT no login.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use kernel::AppError;
use serde::Deserialize;
use serde_json::json;
use users_application::dto::UserListFilter;
use users_application::{Commands, Requester, UsersService};
use users_domain::UserStatus;
use uuid::Uuid;
use web_common::security::RoutePolicy;
use web_common::{ApiResult, Auth, Claims, JwtKeys, Tenant};

/// Duração da sessão.
pub const SESSION_HOURS: i64 = 12;

type AppState = Arc<UsersService>;

/// Opções do adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct RouterOptions {
    /// Cadastro aberto (`/api/auth/register`). Desligado: só o administrador cria contas
    /// (`POST /api/admin/users`), como em sistemas internos.
    pub open_registration: bool,
}

/// Rotas deste adapter que precisam de limite apertado (força bruta e robôs).
pub fn route_policy(policy: RoutePolicy) -> RoutePolicy {
    policy.auth(&[
        "/api/auth/login",
        "/api/auth/register",
        "/api/auth/forgot-password",
        "/api/auth/reset-password",
        "/api/auth/change-password",
        "/api/auth/verify-email",
    ])
}

pub fn router(service: Arc<UsersService>, options: RouterOptions) -> Router {
    let router = Router::new();
    let router = if options.open_registration { router.route("/api/auth/register", post(register)) } else { router };
    router
        .route("/api/auth/verify-email", post(verify_email))
        .route("/api/auth/login", post(login))
        .route("/api/auth/me", get(me))
        .route("/api/auth/forgot-password", post(forgot_password))
        .route("/api/auth/reset-password", post(reset_password))
        .route("/api/auth/change-password", post(change_password))
        .route("/api/users", get(list_users))
        .route("/api/users/{id}", get(get_user))
        .route("/api/users/{id}/name", put(rename))
        .route("/api/users/{id}/deactivate", post(deactivate))
        .route("/api/users/{id}/reactivate", post(reactivate))
        .route("/api/users/{id}/roles/{role_id}", post(assign_role).delete(revoke_role))
        .route("/api/roles", get(list_roles).post(create_role))
        .route("/api/admin/users", post(create_member))
        .with_state(service)
}

/// Quem pede (token do mesmo tenant). A permissão é decidida nos casos de uso.
fn requester(claims: &Claims, tenant: kernel::TenantId) -> ApiResult<Requester> {
    claims.ensure_tenant(tenant)?;
    Ok(Requester::new(claims.sub, claims.roles.clone()))
}

// ---------- Autenticação ----------

async fn register(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Json(cmd): Json<Commands::RegisterUser>,
) -> ApiResult<impl IntoResponse> {
    let id = s.register(t, cmd).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn verify_email(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Json(cmd): Json<Commands::VerifyEmail>,
) -> ApiResult<StatusCode> {
    s.verify_email(t, cmd).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Login: valida a senha (com bloqueio por tentativas) e devolve um JWT com os papéis.
async fn login(
    State(s): State<AppState>,
    Extension(keys): Extension<JwtKeys>,
    Tenant(t): Tenant,
    Json(cmd): Json<Commands::Login>,
) -> ApiResult<impl IntoResponse> {
    let user_id = s.login(t, cmd).await?;
    session(&s, &keys, t, user_id).await
}

/// JWT da sessão + dados do usuário (resposta do login).
async fn session(
    s: &UsersService,
    keys: &JwtKeys,
    t: kernel::TenantId,
    user_id: Uuid,
) -> ApiResult<Json<serde_json::Value>> {
    let user = s.session_user(t, user_id).await?;
    let now = chrono::Utc::now().timestamp();
    let claims = Claims {
        sub: user.id,
        tid: t.0,
        name: user.name.clone(),
        email: user.email.clone(),
        roles: user.roles.clone(),
        iat: now,
        exp: now + SESSION_HOURS * 3600,
    };
    Ok(Json(json!({
        "token": keys.issue(&claims),
        "expiresAt": claims.exp,
        "user": { "id": user.id, "name": user.name, "email": user.email, "roles": user.roles },
    })))
}

async fn me(State(s): State<AppState>, Tenant(t): Tenant, Auth(claims): Auth) -> ApiResult<impl IntoResponse> {
    let by = requester(&claims, t)?;
    Ok(Json(s.get_user(&by, t, claims.sub).await?))
}

#[derive(Deserialize)]
struct ForgotPassword {
    email: String,
}

/// Sempre 202: não revela se o e-mail existe.
async fn forgot_password(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Json(body): Json<ForgotPassword>,
) -> ApiResult<StatusCode> {
    s.request_password_reset(t, &body.email).await?;
    Ok(StatusCode::ACCEPTED)
}

async fn reset_password(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Json(cmd): Json<Commands::ResetPassword>,
) -> ApiResult<StatusCode> {
    s.reset_password(t, cmd).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// O próprio usuário troca a senha.
async fn change_password(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(claims): Auth,
    Json(cmd): Json<Commands::ChangePassword>,
) -> ApiResult<StatusCode> {
    claims.ensure_tenant(t)?;
    s.change_password(t, claims.sub, cmd).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Administração de usuários ----------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ListParams {
    page: Option<u32>,
    page_size: Option<u32>,
    search: Option<String>,
    status: Option<String>,
}

async fn list_users(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(c): Auth,
    Query(p): Query<ListParams>,
) -> ApiResult<impl IntoResponse> {
    let by = requester(&c, t)?;
    let status = match p.status.as_deref() {
        None | Some("") => None,
        Some(raw) => Some(
            UserStatus::parse(raw).ok_or_else(|| AppError::validation("user.status_invalid", "Status inválido."))?,
        ),
    };
    let filter =
        UserListFilter { page: p.page.unwrap_or(1), page_size: p.page_size.unwrap_or(20), search: p.search, status };
    Ok(Json(s.list_users(&by, t, filter).await?))
}

async fn get_user(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(c): Auth,
    Path(id): Path<Uuid>,
) -> ApiResult<impl IntoResponse> {
    Ok(Json(s.get_user(&requester(&c, t)?, t, id).await?))
}

#[derive(Deserialize)]
struct Rename {
    name: String,
}

async fn rename(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(c): Auth,
    Path(id): Path<Uuid>,
    Json(body): Json<Rename>,
) -> ApiResult<StatusCode> {
    s.rename(&requester(&c, t)?, t, id, &body.name).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn deactivate(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(c): Auth,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.deactivate(&requester(&c, t)?, t, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reactivate(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(c): Auth,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    s.reactivate(&requester(&c, t)?, t, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn assign_role(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(c): Auth,
    Path((id, role_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    s.assign_role(&requester(&c, t)?, t, id, role_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_role(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(c): Auth,
    Path((id, role_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    s.revoke_role(&requester(&c, t)?, t, id, role_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_roles(State(s): State<AppState>, Tenant(t): Tenant, Auth(c): Auth) -> ApiResult<impl IntoResponse> {
    Ok(Json(s.list_roles(&requester(&c, t)?, t).await?))
}

async fn create_role(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(c): Auth,
    Json(cmd): Json<Commands::CreateRole>,
) -> ApiResult<impl IntoResponse> {
    let id = s.create_role(&requester(&c, t)?, t, cmd).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

#[derive(Deserialize)]
struct CreateMember {
    email: String,
    name: String,
    password: String,
    role: String,
}

/// Admin cria (ou promove) um usuário já ativo, com o papel informado.
async fn create_member(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Auth(c): Auth,
    Json(body): Json<CreateMember>,
) -> ApiResult<impl IntoResponse> {
    let id = s.create_member(&requester(&c, t)?, t, &body.email, &body.name, &body.password, &body.role).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}
