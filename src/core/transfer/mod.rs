pub mod conflict;
pub mod queue;
pub mod worker;

use uuid::Uuid;

use crate::core::vfs::VfsPath;

pub use conflict::{ConflictAction, ConflictDecision, ConflictPrompt, suggest_rename};
pub use queue::{TransferEndpoint, TransferQueue, TransferQueueConfig};

/// Unique identifier for an individual transfer job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransferId(Uuid);

impl TransferId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for TransferId {
    fn default() -> Self {
        Self::new()
    }
}

/// Groups multiple transfers initiated together so "Apply to all" conflict policies stay scoped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BatchId(Uuid);

impl BatchId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for BatchId {
    fn default() -> Self {
        Self::new()
    }
}

/// Transfer operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferKind {
    Copy,
    Move,
}

/// Lifecycle state of a transfer job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferStatus {
    Queued,
    Running,
    Paused,
    WaitingConflict,
    Completed,
    Skipped,
    Cancelled,
    Failed(String),
}

/// Point-in-time snapshot of a transfer job (throttled for UI rendering).
#[derive(Debug, Clone, PartialEq)]
pub struct TransferSnapshot {
    pub id: TransferId,
    pub batch_id: BatchId,
    pub kind: TransferKind,
    pub source_path: VfsPath,
    pub dest_path: VfsPath,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub bytes_per_sec: u64,
    pub eta_seconds: Option<u64>,
    pub status: TransferStatus,
}

/// Event emitted on `TransferQueue::subscribe_events()`.
#[derive(Debug, Clone)]
pub enum TransferEvent {
    Updated(TransferSnapshot),
}
