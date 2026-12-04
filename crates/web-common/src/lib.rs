//! Peças HTTP compartilhadas: autenticação por JWT (HS256), resolução do tenant e
//! conversão de erros em Problem Details. Nenhuma regra de negócio aqui.

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use kernel::{AppError, ErrorKind, TenantId};
use serde_json::json;
use uuid::Uuid;

pub mod jwt;
pub mod security;

pub use jwt::{Claims, JwtKeys};

pub const TENANT_HEADER: &str = "x-tenant-id";

/// Tenant padrão da instalação (um tenant só). Inserido como `Extension` pela composition root.
#[derive(Debug, Clone, Copy)]
pub struct DefaultTenant(pub TenantId);

/// Tenant da requisição: cabeçalho `X-Tenant-Id` ou, na falta dele, o tenant padrão.
pub struct Tenant(pub TenantId);

impl<S: Send + Sync> FromRequestParts<S> for Tenant {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        if let Some(raw) = parts.headers.get(TENANT_HEADER) {
            let id =
                raw.to_str().ok().and_then(|v| Uuid::parse_str(v).ok()).filter(|id| !id.is_nil()).ok_or_else(|| {
                    ApiError(AppError::validation("tenant.invalid", "Cabeçalho X-Tenant-Id inválido."))
                })?;
            return Ok(Tenant(TenantId(id)));
        }
        parts
            .extensions
            .get::<DefaultTenant>()
            .map(|d| Tenant(d.0))
            .ok_or_else(|| ApiError(AppError::validation("tenant.missing", "Cabeçalho X-Tenant-Id ausente.")))
    }
}

/// Port: confirma, a cada requisição, que a sessão do token ainda vale e devolve os papéis
/// ATUAIS do usuário (`None` = sessão encerrada: conta desativada, senha trocada ou papel
/// retirado). Implementado na composition root; sem ele, os papéis do token são aceitos.
#[async_trait::async_trait]
pub trait SessionGuard: Send + Sync {
    async fn current_roles(
        &self,
        tenant: TenantId,
        user: Uuid,
        issued_at: i64,
    ) -> Result<Option<Vec<String>>, AppError>;
}

/// `Extension` com o [`SessionGuard`] da aplicação.
#[derive(Clone)]
pub struct Sessions(pub std::sync::Arc<dyn SessionGuard>);

/// Usuário autenticado, se houver. Token inválido, vencido ou com sessão encerrada = 401
/// (nunca vira anônimo em silêncio).
pub struct MaybeAuth(pub Option<Claims>);

impl<S: Send + Sync> FromRequestParts<S> for MaybeAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let Some(header) = parts.headers.get(axum::http::header::AUTHORIZATION) else { return Ok(MaybeAuth(None)) };
        let token =
            header.to_str().ok().and_then(|h| h.strip_prefix("Bearer ")).ok_or_else(|| ApiError(invalid_token()))?;
        let keys = parts
            .extensions
            .get::<JwtKeys>()
            .ok_or_else(|| ApiError(AppError::internal("auth.not_configured", "Autenticação não configurada.")))?;
        let mut claims = keys.verify(token, chrono::Utc::now().timestamp()).map_err(|_| ApiError(invalid_token()))?;
        if let Some(Sessions(guard)) = parts.extensions.get::<Sessions>() {
            match guard.current_roles(TenantId(claims.tid), claims.sub, claims.iat).await? {
                Some(roles) => claims.roles = roles,
                None => return Err(ApiError(session_ended())),
            }
        }
        Ok(MaybeAuth(Some(claims)))
    }
}

fn session_ended() -> AppError {
    AppError::unauthorized("auth.session_ended", "Sua sessão foi encerrada. Entre novamente.")
}

/// Exige usuário autenticado.
pub struct Auth(pub Claims);

impl<S: Send + Sync> FromRequestParts<S> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match MaybeAuth::from_request_parts(parts, state).await?.0 {
            Some(claims) => Ok(Auth(claims)),
            None => Err(ApiError(AppError::unauthorized("auth.required", "Faça login para continuar."))),
        }
    }
}

impl Claims {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    /// O token precisa ser do mesmo tenant da requisição.
    pub fn ensure_tenant(&self, tenant: TenantId) -> Result<(), ApiError> {
        if self.tid == tenant.0 {
            Ok(())
        } else {
            Err(ApiError(AppError::forbidden("auth.wrong_tenant", "Token emitido para outro tenant.")))
        }
    }

    pub fn require_role(&self, role: &str) -> Result<(), ApiError> {
        if self.has_role(role) {
            Ok(())
        } else {
            Err(ApiError(AppError::forbidden("auth.forbidden", "Você não tem permissão para esta operação.")))
        }
    }
}

fn invalid_token() -> AppError {
    AppError::unauthorized("auth.invalid_token", "Sessão inválida ou expirada. Entre novamente.")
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
            ErrorKind::Unauthorized => StatusCode::UNAUTHORIZED,
            ErrorKind::Forbidden => StatusCode::FORBIDDEN,
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            ErrorKind::Conflict => StatusCode::CONFLICT,
            ErrorKind::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = json!({ "status": status.as_u16(), "title": self.0.code, "detail": self.0.message });
        (status, [("content-type", "application/problem+json")], body.to_string()).into_response()
    }
}

pub type ApiResult<T> = Result<T, ApiError>;
