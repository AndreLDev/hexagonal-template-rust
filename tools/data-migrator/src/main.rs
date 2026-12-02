//! Migração de dados entre bancos (ADR-08).
//!
//! ```text
//! data-migrator copy   <origem-url> <destino-url>
//! data-migrator verify <origem-url> <destino-url>
//! ```
//! Ex.: `data-migrator copy sqlite://template.db postgres://postgres:senha@localhost/template`

use std::process::ExitCode;

use users_infra::migration::{self, TableReport};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [command, source_url, target_url] = args.as_slice() else {
        eprintln!("Uso: data-migrator copy|verify <origem-url> <destino-url>");
        return ExitCode::from(2);
    };

    let result = async {
        let source = users_infra::open(source_url).await?;
        let target = users_infra::open(target_url).await?;
        match command.as_str() {
            "copy" => migration::copy(source.as_ref(), target.as_ref()).await,
            "verify" => migration::verify(source.as_ref(), target.as_ref()).await,
            other => Err(format!("comando desconhecido: {other}")),
        }
    }
    .await;

    match result {
        Ok(report) => {
            report.iter().for_each(print_row);
            if migration::all_match(&report) {
                println!("Verificação OK: dados idênticos.");
                ExitCode::SUCCESS
            } else {
                eprintln!("FALHA: divergência encontrada. NÃO faça o cutover.");
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("Erro: {err}");
            ExitCode::from(2)
        }
    }
}

fn print_row(r: &TableReport) {
    println!(
        "  {} {:<18} {}/{} linhas, checksum {:016x}/{:016x}",
        if r.matches() { "OK   " } else { "FALHA" },
        r.source.table,
        r.source.rows,
        r.target.rows,
        r.source.checksum,
        r.target.checksum
    );
}
