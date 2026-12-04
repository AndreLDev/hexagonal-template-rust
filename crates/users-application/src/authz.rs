//! Autorização do contexto Usuários. A checagem é feita nos CASOS DE USO (não no HTTP):
//! qualquer adapter novo (CLI, fila, gRPC) recebe a mesma proteção, e o teste de contrato
//! cobre as permissões sem subir servidor.
//!
//! Para um contexto novo, siga o mesmo desenho: um tipo "quem está pedindo" montado pelo
//! adapter primário (a partir do JWT, com os papéis atuais já conferidos) e uma checagem
//! `require_*` na primeira linha de cada caso de uso protegido.

use kernel::{AppError, AppResult, roles};
use uuid::Uuid;

/// Quem está pedindo a operação (vem do JWT, com os papéis atuais já conferidos).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    pub user_id: Uuid,
    pub roles: Vec<String>,
}

impl Requester {
    pub fn new(user_id: Uuid, roles: Vec<String>) -> Self {
        Self { user_id, roles }
    }

    /// A própria aplicação (preparar o banco, criar o administrador inicial).
    pub fn system() -> Self {
        Self { user_id: Uuid::nil(), roles: vec![roles::ADMIN.to_owned()] }
    }

    pub fn has(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    pub fn is_admin(&self) -> bool {
        self.has(roles::ADMIN)
    }

    /// Usuários e papéis: só o administrador.
    pub(crate) fn require_admin(&self) -> AppResult<()> {
        if self.is_admin() { Ok(()) } else { Err(forbidden()) }
    }

    /// Os próprios dados, ou qualquer um se for administrador.
    pub(crate) fn require_self_or_admin(&self, user_id: Uuid) -> AppResult<()> {
        if self.user_id == user_id { Ok(()) } else { self.require_admin() }
    }
}

fn forbidden() -> AppError {
    AppError::forbidden("auth.forbidden", "Você não tem permissão para esta operação.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissoes_por_papel() {
        let me = Uuid::from_u128(1);
        let member = Requester::new(me, vec!["suporte".into()]);
        assert!(member.require_admin().is_err());
        assert!(member.require_self_or_admin(me).is_ok());
        assert!(member.require_self_or_admin(Uuid::from_u128(2)).is_err());
        let admin = Requester::new(me, vec![roles::ADMIN.into()]);
        assert!(admin.require_self_or_admin(Uuid::from_u128(2)).is_ok());
        assert!(Requester::system().require_admin().is_ok());
    }
}
