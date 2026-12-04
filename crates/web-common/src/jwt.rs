//! JWT HS256 mínimo (sem dependência extra além de HMAC-SHA256).
//! O segredo vem de `JWT_SECRET`; tokens valem algumas horas e carregam os papéis.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const HEADER: &str = r#"{"alg":"HS256","typ":"JWT"}"#;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    /// ID do usuário.
    pub sub: Uuid,
    /// Tenant.
    pub tid: Uuid,
    pub name: String,
    pub email: String,
    pub roles: Vec<String>,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtError {
    Malformed,
    BadSignature,
    Expired,
}

#[derive(Clone)]
pub struct JwtKeys {
    secret: Vec<u8>,
}

impl JwtKeys {
    /// Exige ao menos 32 bytes de segredo.
    pub fn new(secret: &[u8]) -> Result<Self, String> {
        if secret.len() < 32 {
            return Err("JWT_SECRET precisa ter pelo menos 32 caracteres".into());
        }
        Ok(Self { secret: secret.to_vec() })
    }

    fn mac(&self) -> HmacSha256 {
        HmacSha256::new_from_slice(&self.secret).expect("HMAC aceita qualquer tamanho de chave")
    }

    pub fn issue(&self, claims: &Claims) -> String {
        let header = URL_SAFE_NO_PAD.encode(HEADER);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims serializam"));
        let signing_input = format!("{header}.{payload}");
        let mut mac = self.mac();
        mac.update(signing_input.as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{signing_input}.{signature}")
    }

    pub fn verify(&self, token: &str, now: i64) -> Result<Claims, JwtError> {
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JwtError::Malformed);
        };
        let header_json = URL_SAFE_NO_PAD.decode(header).map_err(|_| JwtError::Malformed)?;
        if header_json != HEADER.as_bytes() {
            return Err(JwtError::Malformed); // só aceitamos exatamente HS256 (evita "alg: none")
        }
        let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| JwtError::Malformed)?;
        let mut mac = self.mac();
        mac.update(format!("{header}.{payload}").as_bytes());
        mac.verify_slice(&signature).map_err(|_| JwtError::BadSignature)?; // comparação em tempo constante
        let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).map_err(|_| JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
        if claims.exp <= now {
            return Err(JwtError::Expired);
        }
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> JwtKeys {
        JwtKeys::new(b"um-segredo-de-teste-bem-longo-com-32+").unwrap()
    }
    fn claims(exp: i64) -> Claims {
        Claims {
            sub: Uuid::from_u128(1),
            tid: Uuid::from_u128(2),
            name: "Ana".into(),
            email: "ana@exemplo.com".into(),
            roles: vec!["admin".into()],
            iat: 0,
            exp,
        }
    }

    #[test]
    fn emite_e_valida() {
        let token = keys().issue(&claims(1000));
        assert_eq!(keys().verify(&token, 999).unwrap(), claims(1000));
    }

    #[test]
    fn rejeita_expirado_adulterado_e_outra_chave() {
        let token = keys().issue(&claims(1000));
        assert_eq!(keys().verify(&token, 1000).unwrap_err(), JwtError::Expired);

        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&Claims { roles: vec!["admin".into(), "x".into()], ..claims(1000) }).unwrap());
        parts[1] = &forged;
        assert_eq!(keys().verify(&parts.join("."), 1).unwrap_err(), JwtError::BadSignature);

        let other = JwtKeys::new(b"outro-segredo-de-teste-com-32-caract").unwrap();
        assert_eq!(other.verify(&token, 1).unwrap_err(), JwtError::BadSignature);
        assert!(JwtKeys::new(b"curto").is_err());
    }

    #[test]
    fn rejeita_alg_none() {
        let token = keys().issue(&claims(1000));
        let payload = token.split('.').nth(1).unwrap();
        let none = format!("{}.{payload}.", URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#));
        assert_eq!(keys().verify(&none, 1).unwrap_err(), JwtError::Malformed);
    }
}
