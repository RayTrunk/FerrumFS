use std::collections::HashSet;

use tokio::sync::oneshot;

use super::{BatchId, TransferId};
use crate::core::vfs::Entry;

/// Action chosen by the user (or batch policy) when a destination file already exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictAction {
    Overwrite,
    Skip,
    Rename(Option<String>),
    KeepNewer,
}

/// Decision returned for a `ConflictPrompt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictDecision {
    pub action: ConflictAction,
    pub apply_to_all: bool,
}

/// Interactive conflict request emitted by the transfer engine.
#[derive(Debug)]
pub struct ConflictPrompt {
    pub transfer_id: TransferId,
    pub batch_id: BatchId,
    pub source: Entry,
    pub destination: Entry,
    pub suggested_rename: String,
    pub respond: oneshot::Sender<ConflictDecision>,
}

/// Generate a collision-free filename suggestion (`report.pdf` -> `report (1).pdf`).
pub fn suggest_rename(name: &str, existing: &[String]) -> String {
    let taken: HashSet<&str> = existing.iter().map(String::as_str).collect();
    let (stem, ext) = split_stem_ext(name);

    for i in 1..10_000u32 {
        let candidate = match ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        if !taken.contains(candidate.as_str()) {
            return candidate;
        }
    }
    format!("{name}.copy")
}

fn split_stem_ext(name: &str) -> (&str, Option<&str>) {
    // Dotfiles like `.gitignore` have no extension
    match name.rfind('.') {
        Some(idx) if idx > 0 => (&name[..idx], Some(&name[idx + 1..])),
        _ => (name, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_suggest_rename_increments() {
        let existing = vec!["report.pdf".to_string(), "report (1).pdf".to_string()];
        assert_eq!(suggest_rename("report.pdf", &existing), "report (2).pdf");
        assert_eq!(suggest_rename("Makefile", &[]), "Makefile (1)");
        assert_eq!(suggest_rename(".env", &[]), ".env (1)");
    }
}
