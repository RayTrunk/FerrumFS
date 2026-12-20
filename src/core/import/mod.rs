pub mod filezilla;
pub mod pipeline;
pub mod winscp;

use thiserror::Error;

use crate::core::vault::Bookmark;

pub use filezilla::parse_filezilla_xml;
pub use pipeline::{
    ConflictResolution, ImportItemStatus, ImportPlan, ImportSummary, PlannedImportItem,
    commit_import, plan_import,
};
pub use winscp::{decode_winscp_password, parse_winscp_ini};

/// Origin of an imported bookmark candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportSource {
    FileZilla,
    WinScp,
    SshConfig,
}

/// Non-fatal warnings surfaced during import preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportWarning {
    MasterPasswordProtected {
        bookmark_name: String,
    },
    PasswordDecodeFailed {
        bookmark_name: String,
        reason: String,
    },
    UnsupportedProtocol {
        bookmark_name: String,
        raw: String,
    },
    SkippedMalformedEntry {
        label: String,
        reason: String,
    },
}

/// A parsed bookmark ready for preview and deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportCandidate {
    pub source: ImportSource,
    pub bookmark: Bookmark,
}

/// Complete result of parsing an external bookmark file.
#[derive(Debug, Clone, Default)]
pub struct ImportReport {
    pub candidates: Vec<ImportCandidate>,
    pub warnings: Vec<ImportWarning>,
}

/// Errors returned by bookmark parsers.
#[derive(Debug, Error)]
pub enum ImportError {
    #[error("xml parse error: {0}")]
    Xml(String),
    #[error("invalid WinSCP obscure password: {0}")]
    InvalidWinScpPassword(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
