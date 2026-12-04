//! Adapters técnicos: relógio, IDs, hash de senha, tokens e e-mail.

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use kernel::{Clock, IdGenerator, Timestamp, truncate_micros};
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use users_application::ports::{EmailMessage, EmailSender, PasswordHasher, TokenGenerator};
use users_domain::PasswordHash;
use uuid::Uuid;

/// Relógio do sistema, truncado em µs para ser idêntico em qualquer banco.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        truncate_micros(Utc::now())
    }
}

/// UUID v7: ordenável por tempo (bom para índices) e gerado na aplicação.
pub struct UuidV7;

impl IdGenerator for UuidV7 {
    fn new_id(&self) -> Uuid {
        Uuid::now_v7()
    }
}

/// PBKDF2-SHA256 no MESMO formato do template C# (`pbkdf2-sha256$iter$salt$hash`):
/// as duas implementações conseguem validar as senhas uma da outra.
pub struct Pbkdf2Hasher {
    pub iterations: u32,
}

impl Pbkdf2Hasher {
    /// Recomendação OWASP para PBKDF2-SHA256.
    pub const DEFAULT_ITERATIONS: u32 = 600_000;
    const ALGORITHM: &'static str = "pbkdf2-sha256";
}

impl Default for Pbkdf2Hasher {
    fn default() -> Self {
        Self { iterations: Self::DEFAULT_ITERATIONS }
    }
}

impl PasswordHasher for Pbkdf2Hasher {
    fn hash(&self, password: &str) -> PasswordHash {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut hash = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, self.iterations, &mut hash);
        PasswordHash(format!(
            "{}${}${}${}",
            Self::ALGORITHM,
            self.iterations,
            STANDARD.encode(salt),
            STANDARD.encode(hash)
        ))
    }

    fn verify(&self, password: &str, stored: &PasswordHash) -> bool {
        let parts: Vec<&str> = stored.0.split('$').collect();
        let [algorithm, iterations, salt, expected] = parts.as_slice() else { return false };
        if *algorithm != Self::ALGORITHM {
            return false;
        }
        let (Ok(iterations), Ok(salt), Ok(expected)) =
            (iterations.parse::<u32>(), STANDARD.decode(salt), STANDARD.decode(expected))
        else {
            return false;
        };
        let mut actual = vec![0u8; expected.len()];
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iterations, &mut actual);
        constant_time_eq(&actual, &expected)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 32 bytes aleatórios do SO, em base64 URL-safe.
pub struct RandomTokens;

impl TokenGenerator for RandomTokens {
    fn generate(&self) -> String {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        URL_SAFE_NO_PAD.encode(bytes)
    }
}

/// Adapter de desenvolvimento: "envia" o e-mail escrevendo no log. Troque por SMTP/SES.
///
/// O corpo traz códigos de verificação e de troca de senha: só vai para o log com
/// `log_body = true` (desenvolvimento). Em produção, quem lê os logs não pode tomar uma conta.
pub struct LoggingEmailSender {
    pub log_body: bool,
}

#[async_trait]
impl EmailSender for LoggingEmailSender {
    async fn send(&self, message: EmailMessage) -> Result<(), String> {
        if self.log_body {
            tracing::info!(to = %message.to, subject = %message.subject, body = %message.body, "e-mail (desenvolvimento)");
        } else {
            tracing::info!(to = %message.to, subject = %message.subject, "e-mail não enviado: configure um provedor de e-mail");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_confere_e_e_compativel_com_o_formato_do_csharp() {
        let hasher = Pbkdf2Hasher { iterations: 1_000 };
        let hash = hasher.hash("SenhaForte123");
        assert!(hash.0.starts_with("pbkdf2-sha256$1000$"));
        assert!(hasher.verify("SenhaForte123", &hash));
        assert!(!hasher.verify("errada", &hash));
        assert!(!hasher.verify("SenhaForte123", &PasswordHash("lixo".into())));
    }
}
