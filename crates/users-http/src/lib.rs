//! Adapter primário HTTP. Nenhuma regra de negócio aqui: só HTTP ↔ casos de uso.
//! Autenticação (JWT/cookie) é outro adapter: o login devolve o ID do usuário e a emissão
//! do token fica a cargo da borda.

use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use kernel::{AppError, ErrorKind, TenantId};
use serde::Deserialize;
use serde_json::json;
use users_application::dto::UserListFilter;
use users_application::{Commands, UsersService};
use users_domain::UserStatus;
use uuid::Uuid;

pub const TENANT_HEADER: &str = "x-tenant-id";

type AppState = Arc<UsersService>;

pub fn router(service: Arc<UsersService>) -> Router {
    Router::new()
        .route("/health", get(|| async { Json(json!({ "status": "ok" })) }))
        .route("/api/auth/register", post(register))
        .route("/api/auth/verify-email", post(verify_email))
        .route("/api/auth/login", post(login))
        .route("/api/auth/forgot-password", post(forgot_password))
        .route("/api/auth/reset-password", post(reset_password))
        .route("/api/users", get(list_users))
        .route("/api/users/{id}", get(get_user))
        .route("/api/users/{id}/name", put(rename))
        .route("/api/users/{id}/change-password", post(change_password))
        .route("/api/users/{id}/deactivate", post(deactivate))
        .route("/api/users/{id}/reactivate", post(reactivate))
        .route("/api/users/{id}/roles/{role_id}", post(assign_role).delete(revoke_role))
        .route("/api/roles", get(list_roles).post(create_role))
        .with_state(service)
}

// ---------- Tenant e erros ----------

/// Extrai o tenant do cabeçalho `X-Tenant-Id`. Sem tenant, a requisição nem chega ao caso de uso.
pub struct Tenant(pub TenantId);

impl<S: Send + Sync> FromRequestParts<S> for Tenant {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .headers
            .get(TENANT_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| Uuid::parse_str(v).ok())
            .filter(|id| !id.is_nil())
            .map(|id| Tenant(TenantId(id)))
            .ok_or_else(|| {
                ApiError(AppError::validation("tenant.missing", "Cabeçalho X-Tenant-Id ausente ou inválido."))
            })
    }
}

/// Erro → Problem Details (RFC 9457).
pub struct ApiError(pub AppError);

impl From<AppError> for ApiError {
    fn from(err: AppError) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self.0.kind {
            ErrorKind::Validation => StatusCode::BAD_REQUEST,
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            ErrorKind::Conflict => StatusCode::CONFLICT,
            ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = json!({ "status": status.as_u16(), "title": self.0.code, "detail": self.0.message });
        (status, [("content-type", "application/problem+json")], body.to_string()).into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

// ---------- Auth ----------

async fn register(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Json(cmd): Json<Commands::RegisterUser>,
) -> ApiResult<impl IntoResponse> {
    let id = s.register(t, cmd).await?;
    Ok((StatusCode::CREATED, [("location", format!("/api/users/{id}"))], Json(json!({ "id": id }))))
}

async fn verify_email(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Json(cmd): Json<Commands::VerifyEmail>,
) -> ApiResult<StatusCode> {
    s.verify_email(t, cmd).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn login(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Json(cmd): Json<Commands::Login>,
) -> ApiResult<impl IntoResponse> {
    let user_id = s.login(t, cmd).await?;
    Ok(Json(json!({ "userId": user_id })))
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

// ---------- Usuários ----------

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
    Query(p): Query<ListParams>,
) -> ApiResult<impl IntoResponse> {
    let status = match p.status.as_deref() {
        None => None,
        Some(raw) => Some(
            UserStatus::parse(raw).ok_or_else(|| AppError::validation("user.status_invalid", "Status inválido."))?,
        ),
    };
    let filter =
        UserListFilter { page: p.page.unwrap_or(1), page_size: p.page_size.unwrap_or(20), search: p.search, status };
    Ok(Json(s.list_users(t, filter).await?))
}

async fn get_user(State(s): State<AppState>, Tenant(t): Tenant, Path(id): Path<Uuid>) -> ApiResult<impl IntoResponse> {
    Ok(Json(s.get_user(t, id).await?))
}

#[derive(Deserialize)]
struct Rename {
    name: String,
}

async fn rename(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Path(id): Path<Uuid>,
    Json(body): Json<Rename>,
) -> ApiResult<StatusCode> {
    s.rename(t, id, &body.name).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn change_password(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Path(id): Path<Uuid>,
    Json(cmd): Json<Commands::ChangePassword>,
) -> ApiResult<StatusCode> {
    s.change_password(t, id, cmd).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn deactivate(State(s): State<AppState>, Tenant(t): Tenant, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    s.deactivate(t, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reactivate(State(s): State<AppState>, Tenant(t): Tenant, Path(id): Path<Uuid>) -> ApiResult<StatusCode> {
    s.reactivate(t, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn assign_role(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Path((id, role_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    s.assign_role(t, id, role_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_role(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Path((id, role_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    s.revoke_role(t, id, role_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- Papéis ----------

async fn list_roles(State(s): State<AppState>, Tenant(t): Tenant) -> ApiResult<impl IntoResponse> {
    Ok(Json(s.list_roles(t).await?))
}

async fn create_role(
    State(s): State<AppState>,
    Tenant(t): Tenant,
    Json(cmd): Json<Commands::CreateRole>,
) -> ApiResult<impl IntoResponse> {
    let id = s.create_role(t, cmd).await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}
