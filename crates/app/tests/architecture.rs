//! Regra de dependência da arquitetura hexagonal, verificada nos Cargo.toml.
//! O compilador já impede o domínio de usar o que não declara; este teste impede que
//! alguém DECLARE uma dependência proibida. Ao criar um módulo novo, acrescente aqui.

use std::path::Path;

/// Crates de infraestrutura que o núcleo nunca pode conhecer.
const INFRA: &[&str] = &["sqlx", "axum", "tokio", "tower", "reqwest", "users-infra", "users-http", "web-common"];

fn dependencies_of(krate: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(krate).join("Cargo.toml");
    let manifest = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    // Só a seção [dependencies] (dev-dependencies podem usar runtime de teste).
    manifest
        .split("[dependencies]")
        .nth(1)
        .map(|rest| rest.split("\n[").next().unwrap_or_default().to_string())
        .unwrap_or_default()
}

fn declares(deps: &str, name: &str) -> bool {
    deps.lines().any(|line| {
        line.trim_start().starts_with(&format!("{name} ")) || line.trim_start().starts_with(&format!("{name}."))
    })
}

#[test]
fn nucleo_nao_depende_de_infraestrutura() {
    for krate in ["kernel", "users-domain", "users-application"] {
        let deps = dependencies_of(krate);
        for forbidden in INFRA {
            assert!(!declares(&deps, forbidden), "{krate} não pode depender de {forbidden}");
        }
    }
}

#[test]
fn dominio_nao_depende_da_aplicacao() {
    let deps = dependencies_of("users-domain");
    assert!(!declares(&deps, "users-application"));
    assert!(!declares(&deps, "async-trait"), "domínio não faz I/O, não precisa de async");
}

#[test]
fn adapter_http_nao_conhece_o_banco() {
    let deps = dependencies_of("users-http");
    assert!(!declares(&deps, "users-infra"));
    assert!(!declares(&deps, "sqlx"));
}

#[test]
fn pecas_http_compartilhadas_nao_conhecem_banco_nem_contextos() {
    // web-common é genérico: JWT, tenant, Problem Details e a camada de segurança.
    let deps = dependencies_of("web-common");
    for forbidden in ["sqlx", "users-infra", "users-domain", "users-application", "users-http"] {
        assert!(!declares(&deps, forbidden), "web-common não pode depender de {forbidden}");
    }
}
