//! Camada de proteção HTTP da API (vale para todas as rotas):
//!
//! - **limite de requisições por origem** (janela fixa de 1 minuto), mais apertado em login,
//!   recuperação de senha e escritas públicas — contra força bruta e robôs;
//! - **tempo máximo por requisição** (uma consulta travada não segura conexões para sempre);
//! - **cabeçalhos de segurança** em toda resposta (sem cache, sem sniffing, sem iframe).
//!
//! O tamanho máximo do corpo fica no `DefaultBodyLimit` do axum (ver `app`). Quais rotas
//! são sensíveis cada adapter HTTP declara numa [`RoutePolicy`]; este módulo é genérico.
//!
//! O IP do cliente vem no cabeçalho [`CLIENT_IP_HEADER`], colocado por quem está na frente
//! da API: o proxy (Caddy, em `deploy/Caddyfile`, SOBRESCREVE o cabeçalho com o IP real) ou
//! um BFF que repasse o IP do navegador. A API só é alcançável pela rede interna do compose,
//! então ninguém de fora consegue forjá-lo direto. Chamadas sem ele (healthcheck, um BFF
//! montando páginas) não entram no limite geral; login e escritas públicas contam sempre.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

pub const CLIENT_IP_HEADER: &str = "x-client-ip";
const INTERNAL: &str = "interno";
/// Teto de origens acompanhadas ao mesmo tempo (proteção de memória).
const MAX_KEYS: usize = 100_000;

/// Quantas requisições cada classe aceita por minuto e por origem.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Login, senha, cadastro, convites: alvo de força bruta.
    pub auth: u32,
    /// Escritas públicas sem login (pedir orçamento, reservar pelo link, pedir acesso).
    pub public_write: u32,
    /// Todo o resto.
    pub general: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self { auth: 10, public_write: 20, general: 600 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Class {
    Auth,
    PublicWrite,
    General,
}

/// Quais rotas têm limite apertado. Cada adapter HTTP declara as suas (este módulo não
/// conhece rota nenhuma) e a composition root junta tudo.
#[derive(Debug, Clone, Default)]
pub struct RoutePolicy {
    auth: Vec<String>,
    public_write: Vec<(Method, String)>,
    secret_prefixes: Vec<String>,
}

impl RoutePolicy {
    /// Rotas de autenticação (qualquer método): alvo de força bruta.
    pub fn auth(mut self, paths: &[&str]) -> Self {
        self.auth.extend(paths.iter().map(|p| (*p).to_owned()));
        self
    }

    /// Escrita pública sem login (ex.: `POST /api/contact`).
    pub fn public_write(mut self, method: Method, path: &str) -> Self {
        self.public_write.push((method, path.to_owned()));
        self
    }

    /// Prefixo de links com segredo no caminho (ex.: `/api/links/by-token/`): toda
    /// requisição conta como escrita pública (dificulta adivinhar segredos) e o segredo
    /// vira `***` nos logs.
    pub fn secret_prefix(mut self, prefix: &str) -> Self {
        self.secret_prefixes.push(prefix.to_owned());
        self
    }

    fn classify(&self, method: &Method, path: &str) -> Class {
        if self.auth.iter().any(|p| p == path) {
            Class::Auth
        } else if self.secret_prefixes.iter().any(|p| path.starts_with(p.as_str()))
            || self.public_write.iter().any(|(m, p)| m == method && p == path)
        {
            Class::PublicWrite
        } else {
            Class::General
        }
    }

    /// Caminho seguro para log: o segredo depois de um prefixo secreto vira `***`.
    pub fn redacted(&self, path: &str) -> String {
        for prefix in &self.secret_prefixes {
            if let Some(rest) = path.strip_prefix(prefix.as_str()) {
                let tail = rest.find('/').map_or("", |j| &rest[j..]);
                return format!("{prefix}***{tail}");
            }
        }
        path.to_owned()
    }
}

/// (origem, classe) → (início da janela, requisições na janela).
type Buckets = HashMap<(String, Class), (Instant, u32)>;

/// Contadores em memória (uma instância da API). Um job limpa as janelas vencidas a cada
/// minuto, fora do caminho da requisição (nenhuma requisição paga a varredura).
#[derive(Clone)]
pub struct RateLimiter {
    limits: Limits,
    policy: Arc<RoutePolicy>,
    window: Duration,
    buckets: Arc<Mutex<Buckets>>,
}

impl RateLimiter {
    /// Limitador sem job de limpeza (testes). No servidor, use [`RateLimiter::start`].
    pub fn new(limits: Limits, policy: RoutePolicy) -> Self {
        Self {
            limits,
            policy: Arc::new(policy),
            window: Duration::from_secs(60),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Cria o limitador e inicia o job de limpeza (precisa de um runtime tokio).
    pub fn start(limits: Limits, policy: RoutePolicy) -> Self {
        let limiter = Self::new(limits, policy);
        let cleaner = limiter.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(cleaner.window);
            loop {
                tick.tick().await;
                cleaner.purge(Instant::now());
            }
        });
        limiter
    }

    fn purge(&self, now: Instant) {
        let window = self.window;
        self.buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, (start, _)| now.duration_since(*start) < window);
    }

    /// `Ok` = pode seguir; `Err(segundos)` = estourou, tente de novo depois.
    fn check(&self, origin: &str, class: Class, now: Instant) -> Result<(), u64> {
        let max = match class {
            Class::Auth => self.limits.auth,
            Class::PublicWrite => self.limits.public_write,
            Class::General => self.limits.general,
        };
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let key = (origin.to_owned(), class);
        // Mapa cheio (ataque com muitas origens): origem nova espera a próxima limpeza.
        if buckets.len() >= MAX_KEYS && !buckets.contains_key(&key) {
            return Err(self.window.as_secs());
        }
        let entry = buckets.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        if entry.1 > max {
            let left = self.window.saturating_sub(now.duration_since(entry.0));
            return Err(left.as_secs().max(1));
        }
        Ok(())
    }
}

/// Origem do pedido para o limite: o IPv4 inteiro ou o prefixo /64 do IPv6 (quem tem um /64
/// tem bilhões de endereços; contar por endereço deixaria contornar o limite).
/// Sem cabeçalho válido = chamada interna (healthcheck ou um BFF montando páginas).
fn client_origin(req: &Request) -> String {
    let parsed =
        req.headers().get(CLIENT_IP_HEADER).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<IpAddr>().ok());
    match parsed {
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
        None => INTERNAL.to_owned(),
    }
}

/// Middleware de limite por origem (use com `axum::middleware::from_fn_with_state`).
pub async fn rate_limit(State(limiter): State<RateLimiter>, req: Request, next: Next) -> Response {
    let class = limiter.policy.classify(req.method(), req.uri().path());
    let origin = client_origin(&req);
    // Sem IP = chamada interna (healthcheck, BFF montando páginas): fica fora
    // do limite geral. Login e escritas públicas contam sempre, mesmo sem IP.
    if origin == INTERNAL && class == Class::General {
        return next.run(req).await;
    }
    match limiter.check(&origin, class, Instant::now()) {
        Ok(()) => next.run(req).await,
        Err(retry_after) => {
            tracing::warn!(%origin, path = %limiter.policy.redacted(req.uri().path()), ?class, "limite de requisições atingido");
            let body = json!({
                "status": 429,
                "title": "rate_limited",
                "detail": "Muitas tentativas em pouco tempo. Aguarde um minuto e tente de novo."
            });
            let mut res = (StatusCode::TOO_MANY_REQUESTS, body.to_string()).into_response();
            res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
            if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, v);
            }
            res
        }
    }
}

/// Corta requisições que passam do tempo (devolve 503). Use com
/// `from_fn_with_state(policy, timeout)` para o log não mostrar segredos de links.
pub async fn timeout(State(policy): State<Arc<RoutePolicy>>, req: Request, next: Next) -> Response {
    const MAX: Duration = Duration::from_secs(30);
    let path = policy.redacted(req.uri().path());
    match tokio::time::timeout(MAX, next.run(req)).await {
        Ok(res) => res,
        Err(_) => {
            tracing::error!(%path, "requisição passou de 30s e foi cancelada");
            let body =
                json!({ "status": 503, "title": "timeout", "detail": "O servidor demorou demais. Tente novamente." });
            (StatusCode::SERVICE_UNAVAILABLE, [(header::CONTENT_TYPE, "application/problem+json")], body.to_string())
                .into_response()
        }
    }
}

/// Cabeçalhos de segurança em toda resposta da API (nada em iframe; JSON nunca vai para cache).
pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut res: Response<Body> = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"));
    // Padrão: nada em cache. Só rotas que dizem o contrário (ex.: imagens públicas) ficam em cache.
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    h.insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> RoutePolicy {
        RoutePolicy::default()
            .auth(&["/api/auth/login"])
            .public_write(Method::POST, "/api/contact")
            .secret_prefix("/api/links/by-token/")
    }

    #[test]
    fn login_tem_cota_propria_e_zera_na_janela_seguinte() {
        let limiter = RateLimiter::new(Limits { auth: 2, public_write: 5, general: 100 }, policy());
        let t0 = Instant::now();
        assert!(limiter.check("1.2.3.4", Class::Auth, t0).is_ok());
        assert!(limiter.check("1.2.3.4", Class::Auth, t0).is_ok());
        assert!(limiter.check("1.2.3.4", Class::Auth, t0).is_err());
        // Outra origem e outra classe não são afetadas.
        assert!(limiter.check("5.6.7.8", Class::Auth, t0).is_ok());
        assert!(limiter.check("1.2.3.4", Class::General, t0).is_ok());
        // Passado um minuto, libera.
        assert!(limiter.check("1.2.3.4", Class::Auth, t0 + Duration::from_secs(61)).is_ok());
    }

    #[test]
    fn ipv6_conta_por_prefixo_64_e_ipv4_por_endereco() {
        let origin = |ip: &str| {
            let req = Request::builder().header(CLIENT_IP_HEADER, ip).body(Body::empty()).unwrap();
            client_origin(&req)
        };
        assert_eq!(origin("2804:14c:1:2:aaaa::1"), origin("2804:14c:1:2:bbbb::9"));
        assert_ne!(origin("2804:14c:1:2::1"), origin("2804:14c:1:3::1"));
        assert_eq!(origin("::ffff:10.0.0.7"), "10.0.0.7");
        assert_eq!(origin("1.2.3.4"), "1.2.3.4");
        assert_eq!(origin("lixo"), INTERNAL);
    }

    #[test]
    fn mapa_cheio_recusa_origem_nova_ate_a_limpeza() {
        let limiter = RateLimiter::new(Limits::default(), policy());
        let t0 = Instant::now();
        {
            let mut b = limiter.buckets.lock().unwrap();
            for i in 0..MAX_KEYS {
                b.insert((i.to_string(), Class::General), (t0, 1));
            }
        }
        assert!(limiter.check("nova", Class::General, t0).is_err());
        // Quem já está no mapa continua sendo atendido.
        assert!(limiter.check("0", Class::General, t0).is_ok());
        let later = t0 + Duration::from_secs(61);
        limiter.purge(later);
        assert!(limiter.check("nova", Class::General, later).is_ok());
    }

    #[test]
    fn segredo_do_link_nao_vai_para_o_log() {
        let p = policy();
        assert_eq!(p.redacted("/api/links/by-token/abc123/reserve"), "/api/links/by-token/***/reserve");
        assert_eq!(p.redacted("/api/links/by-token/abc123"), "/api/links/by-token/***");
        assert_eq!(p.redacted("/api/users"), "/api/users");
    }

    #[test]
    fn classifica_rotas() {
        let p = policy();
        assert_eq!(p.classify(&Method::POST, "/api/auth/login"), Class::Auth);
        assert_eq!(p.classify(&Method::POST, "/api/contact"), Class::PublicWrite);
        assert_eq!(p.classify(&Method::GET, "/api/contact"), Class::General);
        assert_eq!(p.classify(&Method::GET, "/api/users"), Class::General);
        assert_eq!(p.classify(&Method::GET, "/api/links/by-token/abc"), Class::PublicWrite);
    }
}
