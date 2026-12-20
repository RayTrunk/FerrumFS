use std::collections::VecDeque;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use crate::core::vfs::{FileSystem, VfsError, VfsPath};

pub const CHUNK_SIZE: usize = 64 * 1024;
const SPEED_WINDOW: Duration = Duration::from_secs(5);
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(100);

/// Cooperative control signal for a running transfer job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobControl {
    Running,
    Paused,
    Cancelled,
}

/// Sliding-window throughput & ETA estimator (5-second window).
pub struct SpeedTracker {
    samples: VecDeque<(Instant, u64)>,
    window_bytes: u64,
}

impl Default for SpeedTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SpeedTracker {
    pub fn new() -> Self {
        Self {
            samples: VecDeque::new(),
            window_bytes: 0,
        }
    }

    pub fn record(&mut self, bytes: u64) {
        let now = Instant::now();
        self.samples.push_back((now, bytes));
        self.window_bytes = self.window_bytes.saturating_add(bytes);
        self.prune(now);
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&(ts, b)) = self.samples.front() {
            if now.duration_since(ts) > SPEED_WINDOW {
                self.samples.pop_front();
                self.window_bytes = self.window_bytes.saturating_sub(b);
            } else {
                break;
            }
        }
    }

    pub fn bytes_per_sec(&mut self) -> u64 {
        let now = Instant::now();
        self.prune(now);
        let Some(&(oldest, _)) = self.samples.front() else {
            return 0;
        };
        let elapsed = now.duration_since(oldest).as_secs_f64().max(0.05);
        (self.window_bytes as f64 / elapsed) as u64
    }

    pub fn eta_seconds(&mut self, remaining_bytes: u64) -> Option<u64> {
        remaining_bytes.checked_div(self.bytes_per_sec())
    }
}

/// Outcome of streaming a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamOutcome {
    Completed,
    Cancelled,
}

/// Copy a single file from `src_fs` to `dst_fs` in 64 KiB chunks with live pause/resume/cancel
/// and throttled progress callbacks.
#[allow(clippy::too_many_arguments)]
pub async fn stream_copy_file<F>(
    src_fs: &dyn FileSystem,
    src_path: &VfsPath,
    dst_fs: &dyn FileSystem,
    dst_path: &VfsPath,
    total_bytes: u64,
    start_offset: u64,
    control_rx: &mut watch::Receiver<JobControl>,
    mut on_progress: F,
) -> Result<StreamOutcome, VfsError>
where
    F: FnMut(u64, u64, Option<u64>, bool),
{
    let effective_offset = if start_offset > 0 && dst_fs.capabilities().supports_resume {
        start_offset
    } else {
        0
    };

    let mut reader = src_fs.open_read(src_path, effective_offset).await?;
    let mut writer = dst_fs
        .open_write(dst_path, Some(total_bytes), effective_offset)
        .await?;

    let mut transferred = effective_offset;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut speed = SpeedTracker::new();
    let mut last_emit = Instant::now() - PROGRESS_EMIT_INTERVAL;

    loop {
        // Check pause/cancel before reading next chunk
        let current = *control_rx.borrow();
        match current {
            JobControl::Cancelled => return Ok(StreamOutcome::Cancelled),
            JobControl::Paused => {
                on_progress(transferred, 0, None, true);
                loop {
                    if control_rx.changed().await.is_err() {
                        return Ok(StreamOutcome::Cancelled);
                    }
                    let next = *control_rx.borrow();
                    match next {
                        JobControl::Running => break,
                        JobControl::Cancelled => return Ok(StreamOutcome::Cancelled),
                        JobControl::Paused => continue,
                    }
                }
            }
            JobControl::Running => {}
        }

        let n = reader.read(&mut buf).await.map_err(VfsError::Io)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await.map_err(VfsError::Io)?;
        transferred = transferred.saturating_add(n as u64);
        speed.record(n as u64);

        if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
            let bps = speed.bytes_per_sec();
            let remaining = total_bytes.saturating_sub(transferred);
            let eta = speed.eta_seconds(remaining);
            on_progress(transferred, bps, eta, false);
            last_emit = Instant::now();
        }
    }

    writer.shutdown().await.map_err(VfsError::Io)?;
    on_progress(transferred, speed.bytes_per_sec(), Some(0), false);
    Ok(StreamOutcome::Completed)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tempfile::TempDir;

    use super::*;
    use crate::core::vfs::LocalFs;

    #[tokio::test]
    async fn test_pause_and_resume_stream() {
        let tmp = TempDir::new().unwrap();
        let src = VfsPath::local(tmp.path().join("src.bin"));
        let dst = VfsPath::local(tmp.path().join("dst.bin"));
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(src.to_path_buf(), &payload).unwrap();

        let (tx, mut rx) = watch::channel(JobControl::Paused);
        let paused_seen = Arc::new(AtomicBool::new(false));
        let paused_flag = paused_seen.clone();

        let src_c = src.clone();
        let dst_c = dst.clone();
        let total = payload.len() as u64;
        let handle = tokio::spawn(async move {
            let fs = LocalFs::new();
            stream_copy_file(
                &fs,
                &src_c,
                &fs,
                &dst_c,
                total,
                0,
                &mut rx,
                |_, _, _, paused| {
                    if paused {
                        paused_flag.store(true, Ordering::SeqCst);
                    }
                },
            )
            .await
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            paused_seen.load(Ordering::SeqCst),
            "worker should report paused"
        );
        assert!(!handle.is_finished(), "worker must block while paused");

        tx.send(JobControl::Running).unwrap();
        let outcome = handle.await.unwrap().unwrap();
        assert_eq!(outcome, StreamOutcome::Completed);
        assert_eq!(std::fs::read(dst.to_path_buf()).unwrap(), payload);
    }

    #[tokio::test]
    async fn test_cancel_while_paused() {
        let tmp = TempDir::new().unwrap();
        let src = VfsPath::local(tmp.path().join("src.bin"));
        let dst = VfsPath::local(tmp.path().join("dst.bin"));
        std::fs::write(src.to_path_buf(), vec![7u8; 100_000]).unwrap();

        let (tx, mut rx) = watch::channel(JobControl::Paused);
        let handle = tokio::spawn(async move {
            let fs = LocalFs::new();
            stream_copy_file(&fs, &src, &fs, &dst, 100_000, 0, &mut rx, |_, _, _, _| {}).await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        tx.send(JobControl::Cancelled).unwrap();
        assert_eq!(handle.await.unwrap().unwrap(), StreamOutcome::Cancelled);
    }
}
