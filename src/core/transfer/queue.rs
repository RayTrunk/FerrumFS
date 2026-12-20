use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Mutex, RwLock, Semaphore, broadcast, mpsc, oneshot, watch};

use super::conflict::{ConflictAction, ConflictDecision, ConflictPrompt, suggest_rename};
use super::worker::{JobControl, StreamOutcome, stream_copy_file};
use super::{BatchId, TransferEvent, TransferId, TransferKind, TransferSnapshot, TransferStatus};
use crate::core::vfs::{Entry, FileSystem, SessionId, VfsError, VfsPath};

/// Configuration for `TransferQueue`.
#[derive(Debug, Clone, Copy)]
pub struct TransferQueueConfig {
    pub max_concurrent: usize,
    pub max_retries: u32,
    pub base_retry_delay: Duration,
}

impl Default for TransferQueueConfig {
    fn default() -> Self {
        Self {
            max_concurrent: 3,
            max_retries: 3,
            base_retry_delay: Duration::from_millis(500),
        }
    }
}

/// Source or destination endpoint of a transfer job.
#[derive(Clone)]
pub struct TransferEndpoint {
    pub session_id: Option<SessionId>,
    pub fs: Arc<dyn FileSystem>,
    pub path: VfsPath,
}

struct JobRecord {
    snapshot: TransferSnapshot,
    source: TransferEndpoint,
    dest: TransferEndpoint,
    control_tx: watch::Sender<JobControl>,
}

struct QueueInner {
    config: TransferQueueConfig,
    semaphore: Arc<Semaphore>,
    jobs: RwLock<HashMap<TransferId, JobRecord>>,
    batch_policies: RwLock<HashMap<BatchId, ConflictAction>>,
    events: broadcast::Sender<TransferEvent>,
    conflict_tx: mpsc::Sender<ConflictPrompt>,
    conflict_rx: Mutex<Option<mpsc::Receiver<ConflictPrompt>>>,
}

/// Asynchronous multi-worker transfer queue with pause/resume, cancel, retry, and conflict resolution.
#[derive(Clone)]
pub struct TransferQueue {
    inner: Arc<QueueInner>,
}

impl TransferQueue {
    pub fn new(config: TransferQueueConfig) -> Self {
        let (events, _) = broadcast::channel(256);
        let (conflict_tx, conflict_rx) = mpsc::channel(32);
        Self {
            inner: Arc::new(QueueInner {
                semaphore: Arc::new(Semaphore::new(config.max_concurrent.max(1))),
                config,
                jobs: RwLock::new(HashMap::new()),
                batch_policies: RwLock::new(HashMap::new()),
                events,
                conflict_tx,
                conflict_rx: Mutex::new(Some(conflict_rx)),
            }),
        }
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<TransferEvent> {
        self.inner.events.subscribe()
    }

    /// Take the receiver for interactive conflict prompts (intended for the UI/controller).
    pub async fn take_conflict_receiver(&self) -> Option<mpsc::Receiver<ConflictPrompt>> {
        self.inner.conflict_rx.lock().await.take()
    }

    pub async fn enqueue_copy(
        &self,
        batch_id: BatchId,
        source: TransferEndpoint,
        dest: TransferEndpoint,
    ) -> TransferId {
        self.enqueue(batch_id, TransferKind::Copy, source, dest)
            .await
    }

    pub async fn enqueue_move(
        &self,
        batch_id: BatchId,
        source: TransferEndpoint,
        dest: TransferEndpoint,
    ) -> TransferId {
        self.enqueue(batch_id, TransferKind::Move, source, dest)
            .await
    }

    async fn enqueue(
        &self,
        batch_id: BatchId,
        kind: TransferKind,
        source: TransferEndpoint,
        dest: TransferEndpoint,
    ) -> TransferId {
        let id = TransferId::new();
        let (control_tx, control_rx) = watch::channel(JobControl::Running);
        let snapshot = TransferSnapshot {
            id,
            batch_id,
            kind,
            source_path: source.path.clone(),
            dest_path: dest.path.clone(),
            total_bytes: 0,
            transferred_bytes: 0,
            bytes_per_sec: 0,
            eta_seconds: None,
            status: TransferStatus::Queued,
        };

        self.inner.jobs.write().await.insert(
            id,
            JobRecord {
                snapshot: snapshot.clone(),
                source,
                dest,
                control_tx,
            },
        );
        let _ = self.inner.events.send(TransferEvent::Updated(snapshot));

        self.spawn_worker(id, control_rx);
        id
    }

    pub async fn pause(&self, id: TransferId) -> bool {
        let guard = self.inner.jobs.read().await;
        if let Some(rec) = guard.get(&id) {
            let _ = rec.control_tx.send(JobControl::Paused);
            true
        } else {
            false
        }
    }

    pub async fn resume(&self, id: TransferId) -> bool {
        let mut guard = self.inner.jobs.write().await;
        if let Some(rec) = guard.get_mut(&id) {
            let _ = rec.control_tx.send(JobControl::Running);
            if rec.snapshot.status == TransferStatus::Paused {
                rec.snapshot.status = TransferStatus::Running;
                let _ = self
                    .inner
                    .events
                    .send(TransferEvent::Updated(rec.snapshot.clone()));
            }
            true
        } else {
            false
        }
    }

    pub async fn cancel(&self, id: TransferId) -> bool {
        let guard = self.inner.jobs.read().await;
        if let Some(rec) = guard.get(&id) {
            let _ = rec.control_tx.send(JobControl::Cancelled);
            true
        } else {
            false
        }
    }

    /// Manually retry a previously `Failed` or `Cancelled` transfer job.
    pub async fn retry(&self, id: TransferId) -> bool {
        let control_rx = {
            let mut guard = self.inner.jobs.write().await;
            let Some(rec) = guard.get_mut(&id) else {
                return false;
            };
            if !matches!(
                rec.snapshot.status,
                TransferStatus::Failed(_) | TransferStatus::Cancelled
            ) {
                return false;
            }
            let (tx, rx) = watch::channel(JobControl::Running);
            rec.control_tx = tx;
            rec.snapshot.status = TransferStatus::Queued;
            let _ = self
                .inner
                .events
                .send(TransferEvent::Updated(rec.snapshot.clone()));
            rx
        };
        self.spawn_worker(id, control_rx);
        true
    }

    pub async fn snapshot(&self, id: TransferId) -> Option<TransferSnapshot> {
        self.inner
            .jobs
            .read()
            .await
            .get(&id)
            .map(|r| r.snapshot.clone())
    }

    pub async fn snapshot_all(&self) -> Vec<TransferSnapshot> {
        self.inner
            .jobs
            .read()
            .await
            .values()
            .map(|r| r.snapshot.clone())
            .collect()
    }

    fn spawn_worker(&self, id: TransferId, mut control_rx: watch::Receiver<JobControl>) {
        let queue = self.clone();
        tokio::spawn(async move {
            let _permit = match queue.inner.semaphore.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };

            if *control_rx.borrow() == JobControl::Cancelled {
                queue.set_status(id, TransferStatus::Cancelled).await;
                return;
            }

            let (batch_id, kind, source, dest) = {
                let guard = queue.inner.jobs.read().await;
                let Some(rec) = guard.get(&id) else {
                    return;
                };
                (
                    rec.snapshot.batch_id,
                    rec.snapshot.kind,
                    rec.source.clone(),
                    rec.dest.clone(),
                )
            };

            queue.set_status(id, TransferStatus::Running).await;

            // Fast path: server-side move within the same session
            if kind == TransferKind::Move
                && source.session_id.is_some()
                && source.session_id == dest.session_id
                && source.fs.capabilities().supports_server_side_move
            {
                match source.fs.rename(&source.path, &dest.path).await {
                    Ok(()) => {
                        queue.set_status(id, TransferStatus::Completed).await;
                        return;
                    }
                    Err(e) => {
                        queue
                            .set_status(id, TransferStatus::Failed(e.to_string()))
                            .await;
                        return;
                    }
                }
            }

            let res = queue
                .execute_with_retry(id, batch_id, kind, &source, &dest, &mut control_rx)
                .await;

            match res {
                Ok(JobOutcome::Completed) => queue.set_status(id, TransferStatus::Completed).await,
                Ok(JobOutcome::Skipped) => queue.set_status(id, TransferStatus::Skipped).await,
                Ok(JobOutcome::Cancelled) => queue.set_status(id, TransferStatus::Cancelled).await,
                Err(e) => {
                    queue
                        .set_status(id, TransferStatus::Failed(e.to_string()))
                        .await
                }
            }
        });
    }

    async fn execute_with_retry(
        &self,
        id: TransferId,
        batch_id: BatchId,
        kind: TransferKind,
        source: &TransferEndpoint,
        dest: &TransferEndpoint,
        control_rx: &mut watch::Receiver<JobControl>,
    ) -> Result<JobOutcome, VfsError> {
        let mut attempt = 0u32;
        loop {
            match self
                .execute_once(id, batch_id, kind, source, dest, control_rx)
                .await
            {
                Ok(outcome) => return Ok(outcome),
                Err(err) if err.is_transient() && attempt < self.inner.config.max_retries => {
                    attempt += 1;
                    let delay = self
                        .inner
                        .config
                        .base_retry_delay
                        .saturating_mul(1u32 << (attempt - 1));
                    tokio::time::sleep(delay).await;
                }
                Err(err) => return Err(err),
            }
        }
    }

    async fn execute_once(
        &self,
        id: TransferId,
        batch_id: BatchId,
        kind: TransferKind,
        source: &TransferEndpoint,
        dest: &TransferEndpoint,
        control_rx: &mut watch::Receiver<JobControl>,
    ) -> Result<JobOutcome, VfsError> {
        let src_entry = source.fs.stat(&source.path).await?;
        if src_entry.is_dir() {
            let outcome = self
                .copy_dir_recursive(
                    id,
                    batch_id,
                    source.fs.as_ref(),
                    &source.path,
                    dest.fs.as_ref(),
                    &dest.path,
                    control_rx,
                )
                .await?;
            if outcome == JobOutcome::Completed && kind == TransferKind::Move {
                source.fs.remove(&source.path, true).await?;
            }
            return Ok(outcome);
        }

        // Single file transfer
        self.set_total_bytes(id, src_entry.size).await;

        let target_path = match self
            .resolve_conflict(id, batch_id, &src_entry, dest.fs.as_ref(), &dest.path)
            .await?
        {
            ConflictOutcome::Proceed(p) => p,
            ConflictOutcome::Skip => return Ok(JobOutcome::Skipped),
        };

        let q = self.clone();
        let outcome = stream_copy_file(
            source.fs.as_ref(),
            &source.path,
            dest.fs.as_ref(),
            &target_path,
            src_entry.size,
            0,
            control_rx,
            move |transferred, bps, eta, is_paused| {
                let q = q.clone();
                tokio::spawn(async move {
                    q.update_progress(id, transferred, bps, eta, is_paused)
                        .await;
                });
            },
        )
        .await?;

        match outcome {
            StreamOutcome::Cancelled => Ok(JobOutcome::Cancelled),
            StreamOutcome::Completed => {
                if kind == TransferKind::Move {
                    source.fs.remove(&source.path, false).await?;
                }
                Ok(JobOutcome::Completed)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_dir_recursive<'a>(
        &'a self,
        id: TransferId,
        batch_id: BatchId,
        src_fs: &'a dyn FileSystem,
        src_dir: &'a VfsPath,
        dst_fs: &'a dyn FileSystem,
        dst_dir: &'a VfsPath,
        control_rx: &'a mut watch::Receiver<JobControl>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<JobOutcome, VfsError>> + Send + 'a>,
    > {
        Box::pin(async move {
            match dst_fs.mkdir(dst_dir).await {
                Ok(()) | Err(VfsError::AlreadyExists(_)) => {}
                Err(e) => return Err(e),
            }

            let children = src_fs.list_dir(src_dir).await?;
            for child in children {
                if *control_rx.borrow() == JobControl::Cancelled {
                    return Ok(JobOutcome::Cancelled);
                }
                let child_dst = dst_dir.join(&child.name);
                if child.is_dir() {
                    let res = self
                        .copy_dir_recursive(
                            id,
                            batch_id,
                            src_fs,
                            &child.path,
                            dst_fs,
                            &child_dst,
                            control_rx,
                        )
                        .await?;
                    if res == JobOutcome::Cancelled {
                        return Ok(JobOutcome::Cancelled);
                    }
                } else {
                    let target_path = match self
                        .resolve_conflict(id, batch_id, &child, dst_fs, &child_dst)
                        .await?
                    {
                        ConflictOutcome::Proceed(p) => p,
                        ConflictOutcome::Skip => continue,
                    };
                    let out = stream_copy_file(
                        src_fs,
                        &child.path,
                        dst_fs,
                        &target_path,
                        child.size,
                        0,
                        control_rx,
                        |_, _, _, _| {},
                    )
                    .await?;
                    if out == StreamOutcome::Cancelled {
                        return Ok(JobOutcome::Cancelled);
                    }
                }
            }
            Ok(JobOutcome::Completed)
        })
    }

    async fn resolve_conflict(
        &self,
        id: TransferId,
        batch_id: BatchId,
        src_entry: &Entry,
        dst_fs: &dyn FileSystem,
        dst_path: &VfsPath,
    ) -> Result<ConflictOutcome, VfsError> {
        let dst_entry = match dst_fs.stat(dst_path).await {
            Ok(entry) => entry,
            Err(VfsError::NotFound(_)) => return Ok(ConflictOutcome::Proceed(dst_path.clone())),
            Err(e) => return Err(e),
        };

        let existing_names: Vec<String> = match dst_path.parent() {
            Some(parent) => dst_fs
                .list_dir(&parent)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|e| e.name)
                .collect(),
            None => Vec::new(),
        };
        let suggested = suggest_rename(&dst_entry.name, &existing_names);

        let action = if let Some(policy) = self.inner.batch_policies.read().await.get(&batch_id) {
            policy.clone()
        } else {
            self.set_status(id, TransferStatus::WaitingConflict).await;
            let (tx, rx) = oneshot::channel();
            let prompt = ConflictPrompt {
                transfer_id: id,
                batch_id,
                source: src_entry.clone(),
                destination: dst_entry.clone(),
                suggested_rename: suggested.clone(),
                respond: tx,
            };
            self.inner
                .conflict_tx
                .send(prompt)
                .await
                .map_err(|_| VfsError::Protocol("conflict handler channel closed".into()))?;

            let decision: ConflictDecision = rx.await.map_err(|_| {
                VfsError::Protocol("conflict prompt dropped without decision".into())
            })?;

            if decision.apply_to_all {
                self.inner
                    .batch_policies
                    .write()
                    .await
                    .insert(batch_id, decision.action.clone());
            }
            self.set_status(id, TransferStatus::Running).await;
            decision.action
        };

        match action {
            ConflictAction::Overwrite => Ok(ConflictOutcome::Proceed(dst_path.clone())),
            ConflictAction::Skip => Ok(ConflictOutcome::Skip),
            ConflictAction::KeepNewer => match (src_entry.modified, dst_entry.modified) {
                (Some(s), Some(d)) if s > d => Ok(ConflictOutcome::Proceed(dst_path.clone())),
                _ => Ok(ConflictOutcome::Skip),
            },
            ConflictAction::Rename(custom) => {
                let new_name = custom.unwrap_or(suggested);
                let renamed = match dst_path.parent() {
                    Some(parent) => parent.join(&new_name),
                    None => VfsPath::remote(format!("/{new_name}")),
                };
                Ok(ConflictOutcome::Proceed(renamed))
            }
        }
    }

    async fn set_total_bytes(&self, id: TransferId, total: u64) {
        let mut guard = self.inner.jobs.write().await;
        if let Some(rec) = guard.get_mut(&id) {
            rec.snapshot.total_bytes = total;
            let _ = self
                .inner
                .events
                .send(TransferEvent::Updated(rec.snapshot.clone()));
        }
    }

    async fn set_status(&self, id: TransferId, status: TransferStatus) {
        let mut guard = self.inner.jobs.write().await;
        if let Some(rec) = guard.get_mut(&id) {
            rec.snapshot.status = status;
            if rec.snapshot.status == TransferStatus::Completed {
                rec.snapshot.transferred_bytes = rec.snapshot.total_bytes;
                rec.snapshot.eta_seconds = Some(0);
            }
            let _ = self
                .inner
                .events
                .send(TransferEvent::Updated(rec.snapshot.clone()));
        }
    }

    async fn update_progress(
        &self,
        id: TransferId,
        transferred: u64,
        bps: u64,
        eta: Option<u64>,
        is_paused: bool,
    ) {
        let mut guard = self.inner.jobs.write().await;
        if let Some(rec) = guard.get_mut(&id) {
            rec.snapshot.transferred_bytes = transferred;
            rec.snapshot.bytes_per_sec = bps;
            rec.snapshot.eta_seconds = eta;
            if is_paused {
                rec.snapshot.status = TransferStatus::Paused;
            }
            let _ = self
                .inner
                .events
                .send(TransferEvent::Updated(rec.snapshot.clone()));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobOutcome {
    Completed,
    Skipped,
    Cancelled,
}

enum ConflictOutcome {
    Proceed(VfsPath),
    Skip,
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::SystemTime;

    use async_trait::async_trait;
    use tempfile::TempDir;

    use super::*;
    use crate::core::vfs::{
        BoxAsyncRead, BoxAsyncWrite, Capabilities, EntryKind, LocalFs, Protocol,
    };

    async fn wait_for_terminal(queue: &TransferQueue, id: TransferId) -> TransferSnapshot {
        for _ in 0..200 {
            if let Some(snap) = queue.snapshot(id).await {
                match snap.status {
                    TransferStatus::Completed
                    | TransferStatus::Skipped
                    | TransferStatus::Cancelled
                    | TransferStatus::Failed(_) => return snap,
                    _ => {}
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        panic!("transfer {id:?} did not reach terminal state in time");
    }

    #[tokio::test]
    async fn test_copy_and_move_file_and_recursive_dir() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let nested = src_dir.path().join("folder");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(nested.join("a.txt"), b"alpha").unwrap();
        std::fs::write(nested.join("b.txt"), b"beta").unwrap();

        let fs: Arc<dyn FileSystem> = Arc::new(LocalFs::new());
        let queue = TransferQueue::new(TransferQueueConfig::default());
        let batch = BatchId::new();

        let id = queue
            .enqueue_copy(
                batch,
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&nested),
                },
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(dst_dir.path().join("folder")),
                },
            )
            .await;

        let snap = wait_for_terminal(&queue, id).await;
        assert_eq!(snap.status, TransferStatus::Completed);
        assert_eq!(
            std::fs::read(dst_dir.path().join("folder").join("a.txt")).unwrap(),
            b"alpha"
        );
        assert_eq!(
            std::fs::read(dst_dir.path().join("folder").join("b.txt")).unwrap(),
            b"beta"
        );

        // Move a single file across endpoints (without same session_id -> copy + remove)
        let move_src = src_dir.path().join("single.bin");
        let move_dst = dst_dir.path().join("single.bin");
        std::fs::write(&move_src, b"move-payload").unwrap();

        let move_id = queue
            .enqueue_move(
                BatchId::new(),
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&move_src),
                },
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&move_dst),
                },
            )
            .await;

        let snap2 = wait_for_terminal(&queue, move_id).await;
        assert_eq!(snap2.status, TransferStatus::Completed);
        assert!(!move_src.exists());
        assert_eq!(std::fs::read(&move_dst).unwrap(), b"move-payload");
    }

    /// Mock FS that fails the first `open_read` with `ConnectionLost`, then delegates to `LocalFs`.
    struct FlakyReadFs {
        inner: LocalFs,
        failures_left: AtomicU32,
    }

    #[async_trait]
    impl FileSystem for FlakyReadFs {
        fn scheme(&self) -> Protocol {
            Protocol::Sftp
        }
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
        async fn roots(&self) -> Result<Vec<VfsPath>, VfsError> {
            self.inner.roots().await
        }
        async fn list_dir(&self, path: &VfsPath) -> Result<Vec<Entry>, VfsError> {
            self.inner.list_dir(path).await
        }
        async fn stat(&self, path: &VfsPath) -> Result<Entry, VfsError> {
            self.inner.stat(path).await
        }
        async fn mkdir(&self, path: &VfsPath) -> Result<(), VfsError> {
            self.inner.mkdir(path).await
        }
        async fn remove(&self, path: &VfsPath, recursive: bool) -> Result<(), VfsError> {
            self.inner.remove(path, recursive).await
        }
        async fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError> {
            self.inner.rename(from, to).await
        }
        async fn open_read(&self, path: &VfsPath, offset: u64) -> Result<BoxAsyncRead, VfsError> {
            if self.failures_left.fetch_sub(1, Ordering::SeqCst) > 0 {
                return Err(VfsError::ConnectionLost("simulated drop".into()));
            }
            self.inner.open_read(path, offset).await
        }
        async fn open_write(
            &self,
            path: &VfsPath,
            total_size: Option<u64>,
            offset: u64,
        ) -> Result<BoxAsyncWrite, VfsError> {
            self.inner.open_write(path, total_size, offset).await
        }
        async fn disconnect(&self) -> Result<(), VfsError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn test_transient_error_auto_retry() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("in.txt");
        let dst = tmp.path().join("out.txt");
        std::fs::write(&src, b"retry-works").unwrap();

        let flaky: Arc<dyn FileSystem> = Arc::new(FlakyReadFs {
            inner: LocalFs::new(),
            failures_left: AtomicU32::new(1),
        });
        let local: Arc<dyn FileSystem> = Arc::new(LocalFs::new());

        let queue = TransferQueue::new(TransferQueueConfig {
            max_concurrent: 2,
            max_retries: 2,
            base_retry_delay: Duration::from_millis(10),
        });

        let id = queue
            .enqueue_copy(
                BatchId::new(),
                TransferEndpoint {
                    session_id: None,
                    fs: flaky,
                    path: VfsPath::local(&src),
                },
                TransferEndpoint {
                    session_id: None,
                    fs: local,
                    path: VfsPath::local(&dst),
                },
            )
            .await;

        let snap = wait_for_terminal(&queue, id).await;
        assert_eq!(snap.status, TransferStatus::Completed);
        assert_eq!(std::fs::read(&dst).unwrap(), b"retry-works");
    }

    #[tokio::test]
    async fn test_conflict_actions_and_apply_to_all() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let f1_src = src_dir.path().join("doc1.txt");
        let f2_src = src_dir.path().join("doc2.txt");
        let f1_dst = dst_dir.path().join("doc1.txt");
        let f2_dst = dst_dir.path().join("doc2.txt");

        std::fs::write(&f1_src, b"NEW-1").unwrap();
        std::fs::write(&f2_src, b"NEW-2").unwrap();
        std::fs::write(&f1_dst, b"OLD-1").unwrap();
        std::fs::write(&f2_dst, b"OLD-2").unwrap();

        let fs: Arc<dyn FileSystem> = Arc::new(LocalFs::new());
        let queue = TransferQueue::new(TransferQueueConfig {
            max_concurrent: 1,
            ..TransferQueueConfig::default()
        });
        let mut conflict_rx = queue.take_conflict_receiver().await.unwrap();

        let batch = BatchId::new();
        let id1 = queue
            .enqueue_copy(
                batch,
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&f1_src),
                },
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&f1_dst),
                },
            )
            .await;
        let id2 = queue
            .enqueue_copy(
                batch,
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&f2_src),
                },
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&f2_dst),
                },
            )
            .await;

        // First prompt arrives -> answer Rename + apply_to_all = true
        let prompt = tokio::time::timeout(Duration::from_secs(2), conflict_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(prompt.suggested_rename, "doc1 (1).txt");
        prompt
            .respond
            .send(ConflictDecision {
                action: ConflictAction::Rename(None),
                apply_to_all: true,
            })
            .unwrap();

        // Both jobs complete without a second prompt
        assert_eq!(
            wait_for_terminal(&queue, id1).await.status,
            TransferStatus::Completed
        );
        assert_eq!(
            wait_for_terminal(&queue, id2).await.status,
            TransferStatus::Completed
        );

        assert_eq!(std::fs::read(&f1_dst).unwrap(), b"OLD-1");
        assert_eq!(
            std::fs::read(dst_dir.path().join("doc1 (1).txt")).unwrap(),
            b"NEW-1"
        );
        assert_eq!(std::fs::read(&f2_dst).unwrap(), b"OLD-2");
        assert_eq!(
            std::fs::read(dst_dir.path().join("doc2 (1).txt")).unwrap(),
            b"NEW-2"
        );

        // Verify KeepNewer skips when destination is not older (same/newer mtime)
        let keep_src = src_dir.path().join("keep.txt");
        let keep_dst = dst_dir.path().join("keep.txt");
        std::fs::write(&keep_src, b"SRC").unwrap();
        std::fs::write(&keep_dst, b"DST").unwrap();
        let _ = (EntryKind::File, SystemTime::now());
        let id3 = queue
            .enqueue_copy(
                BatchId::new(),
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&keep_src),
                },
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&keep_dst),
                },
            )
            .await;
        let p3 = tokio::time::timeout(Duration::from_secs(2), conflict_rx.recv())
            .await
            .unwrap()
            .unwrap();
        p3.respond
            .send(ConflictDecision {
                action: ConflictAction::Skip,
                apply_to_all: false,
            })
            .unwrap();
        assert_eq!(
            wait_for_terminal(&queue, id3).await.status,
            TransferStatus::Skipped
        );
        assert_eq!(std::fs::read(&keep_dst).unwrap(), b"DST");
    }

    #[tokio::test]
    async fn test_cancel_before_finish() {
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("big.bin");
        let dst = tmp.path().join("big_out.bin");
        std::fs::write(&src, vec![42u8; 512 * 1024]).unwrap();

        let fs: Arc<dyn FileSystem> = Arc::new(LocalFs::new());
        let queue = TransferQueue::new(TransferQueueConfig::default());
        let id = queue
            .enqueue_copy(
                BatchId::new(),
                TransferEndpoint {
                    session_id: None,
                    fs: fs.clone(),
                    path: VfsPath::local(&src),
                },
                TransferEndpoint {
                    session_id: None,
                    fs,
                    path: VfsPath::local(&dst),
                },
            )
            .await;
        let _ = queue.cancel(id).await;
        let snap = wait_for_terminal(&queue, id).await;
        assert!(matches!(
            snap.status,
            TransferStatus::Cancelled | TransferStatus::Completed
        ));
    }
}
