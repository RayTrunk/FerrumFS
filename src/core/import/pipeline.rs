use std::collections::HashMap;

use uuid::Uuid;

use super::ImportCandidate;
use crate::core::vault::{Bookmark, VaultData};
use crate::core::vfs::Protocol;

/// Canonical deduplication key for comparing bookmarks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DedupKey {
    protocol: Protocol,
    host_lower: String,
    port: u16,
    username: String,
}

impl DedupKey {
    fn from_bookmark(b: &Bookmark) -> Self {
        Self {
            protocol: b.protocol,
            host_lower: b.host.trim().to_ascii_lowercase(),
            port: b.port,
            username: b.username.clone(),
        }
    }
}

/// Classification of an import candidate against existing vault bookmarks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportItemStatus {
    New,
    DuplicateExact { existing_id: Uuid },
    Conflict { existing_id: Uuid },
}

/// User-selectable action for each planned import item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictResolution {
    Import,
    Skip,
    OverwriteExisting,
    KeepBoth,
}

/// One entry in the import preview table.
#[derive(Debug, Clone)]
pub struct PlannedImportItem {
    pub candidate: ImportCandidate,
    pub status: ImportItemStatus,
    pub action: ConflictResolution,
}

/// Preview plan created before touching the vault.
#[derive(Debug, Clone, Default)]
pub struct ImportPlan {
    pub items: Vec<PlannedImportItem>,
}

/// Summary of changes applied by `commit_import`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub added: usize,
    pub overwritten: usize,
    pub skipped: usize,
}

/// Compare import candidates against existing vault bookmarks and assign safe default actions.
pub fn plan_import(existing: &[Bookmark], candidates: Vec<ImportCandidate>) -> ImportPlan {
    let mut index: HashMap<DedupKey, &Bookmark> = HashMap::with_capacity(existing.len());
    for bm in existing {
        index.insert(DedupKey::from_bookmark(bm), bm);
    }

    let mut items = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let key = DedupKey::from_bookmark(&candidate.bookmark);
        let (status, action) = match index.get(&key) {
            None => (ImportItemStatus::New, ConflictResolution::Import),
            Some(existing_bm) => {
                if is_exact_match(existing_bm, &candidate.bookmark) {
                    (
                        ImportItemStatus::DuplicateExact {
                            existing_id: existing_bm.id,
                        },
                        ConflictResolution::Skip,
                    )
                } else {
                    (
                        ImportItemStatus::Conflict {
                            existing_id: existing_bm.id,
                        },
                        ConflictResolution::Skip,
                    )
                }
            }
        };

        items.push(PlannedImportItem {
            candidate,
            status,
            action,
        });
    }

    ImportPlan { items }
}

fn is_exact_match(a: &Bookmark, b: &Bookmark) -> bool {
    a.name == b.name
        && a.folder == b.folder
        && a.protocol == b.protocol
        && a.host.eq_ignore_ascii_case(&b.host)
        && a.port == b.port
        && a.username == b.username
        && a.initial_path == b.initial_path
        && a.auth == b.auth
        && a.extra == b.extra
}

/// Apply the approved `ImportPlan` to an unlocked `VaultData`.
pub fn commit_import(vault_data: &mut VaultData, plan: ImportPlan) -> ImportSummary {
    let mut summary = ImportSummary::default();

    for item in plan.items {
        match item.action {
            ConflictResolution::Skip => {
                summary.skipped += 1;
            }
            ConflictResolution::Import | ConflictResolution::KeepBoth => {
                vault_data.bookmarks.push(item.candidate.bookmark);
                summary.added += 1;
            }
            ConflictResolution::OverwriteExisting => {
                let target_id = match item.status {
                    ImportItemStatus::Conflict { existing_id }
                    | ImportItemStatus::DuplicateExact { existing_id } => Some(existing_id),
                    ImportItemStatus::New => None,
                };
                if let Some(id) = target_id
                    && let Some(slot) = vault_data.bookmarks.iter_mut().find(|b| b.id == id)
                {
                    let mut replacement = item.candidate.bookmark;
                    replacement.id = id;
                    *slot = replacement;
                    summary.overwritten += 1;
                    continue;
                }
                vault_data.bookmarks.push(item.candidate.bookmark);
                summary.added += 1;
            }
        }
    }

    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::import::ImportSource;
    use crate::core::vault::{AuthMethod, SecretString};

    #[test]
    fn test_import_pipeline_dedup_and_commit() {
        let existing_bm = Bookmark::new(
            "App Server",
            Protocol::Sftp,
            "app.example.com",
            "ubuntu",
            AuthMethod::Password(SecretString::new("oldpass")),
        );
        let existing_id = existing_bm.id;

        let exact_dup = ImportCandidate {
            source: ImportSource::FileZilla,
            bookmark: existing_bm.clone(),
        };

        let mut conflict_bm = existing_bm.clone();
        conflict_bm.auth = AuthMethod::Password(SecretString::new("newpass"));
        let conflict = ImportCandidate {
            source: ImportSource::WinScp,
            bookmark: conflict_bm,
        };

        let fresh = ImportCandidate {
            source: ImportSource::FileZilla,
            bookmark: Bookmark::new(
                "Backup FTP",
                Protocol::FtpsExplicit,
                "backup.example.com",
                "bak",
                AuthMethod::Prompt,
            ),
        };

        let mut plan = plan_import(
            std::slice::from_ref(&existing_bm),
            vec![exact_dup, conflict, fresh],
        );
        assert_eq!(plan.items.len(), 3);
        assert_eq!(
            plan.items[0].status,
            ImportItemStatus::DuplicateExact { existing_id }
        );
        assert_eq!(plan.items[0].action, ConflictResolution::Skip);

        assert_eq!(
            plan.items[1].status,
            ImportItemStatus::Conflict { existing_id }
        );
        // User chooses to overwrite the conflicting entry
        plan.items[1].action = ConflictResolution::OverwriteExisting;

        assert_eq!(plan.items[2].status, ImportItemStatus::New);
        assert_eq!(plan.items[2].action, ConflictResolution::Import);

        let mut vault = VaultData {
            bookmarks: vec![existing_bm],
            ..VaultData::default()
        };
        let summary = commit_import(&mut vault, plan);
        assert_eq!(
            summary,
            ImportSummary {
                added: 1,
                overwritten: 1,
                skipped: 1
            }
        );
        assert_eq!(vault.bookmarks.len(), 2);
        let updated = vault
            .bookmarks
            .iter()
            .find(|b| b.id == existing_id)
            .unwrap();
        match &updated.auth {
            AuthMethod::Password(p) => assert_eq!(p.expose(), "newpass"),
            other => panic!("expected updated password, got {other:?}"),
        }
    }
}
