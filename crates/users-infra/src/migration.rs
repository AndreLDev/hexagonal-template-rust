//! Migração de dados entre provedores (ADR-08): exporta da origem no formato canônico,
//! importa no destino (que precisa estar vazio) e verifica tabela a tabela.

use crate::{Store, TableDigest};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableReport {
    pub source: TableDigest,
    pub target: TableDigest,
}

impl TableReport {
    pub fn matches(&self) -> bool {
        self.source == self.target
    }
}

pub fn all_match(report: &[TableReport]) -> bool {
    report.iter().all(TableReport::matches)
}

pub async fn copy(source: &dyn Store, target: &dyn Store) -> Result<Vec<TableReport>, String> {
    target.migrate().await.map_err(|e| e.to_string())?;
    if !target.export().await.map_err(|e| e.to_string())?.is_empty() {
        return Err("o destino não está vazio".into());
    }
    let snapshot = source.export().await.map_err(|e| e.to_string())?;
    target.import(&snapshot).await.map_err(|e| e.to_string())?;
    verify(source, target).await
}

/// Compara contagem e checksum de cada tabela. Pode rodar sozinho antes do cutover.
pub async fn verify(source: &dyn Store, target: &dyn Store) -> Result<Vec<TableReport>, String> {
    let a = source.export().await.map_err(|e| e.to_string())?.digest();
    let b = target.export().await.map_err(|e| e.to_string())?.digest();
    Ok(a.into_iter().zip(b).map(|(source, target)| TableReport { source, target }).collect())
}
