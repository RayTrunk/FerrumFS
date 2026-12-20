use std::io::SeekFrom;
use std::path::Path;

use async_trait::async_trait;
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncSeekExt;

use super::{
    BoxAsyncRead, BoxAsyncWrite, Capabilities, Entry, EntryKind, FileSystem, Protocol, VfsError,
    VfsPath,
};

/// Native OS filesystem backend supporting Windows drives and Unix mounts.
#[derive(Debug, Default, Clone)]
pub struct LocalFs;

impl LocalFs {
    pub fn new() -> Self {
        Self
    }

    fn map_io_err(path: &VfsPath, err: std::io::Error) -> VfsError {
        match err.kind() {
            std::io::ErrorKind::NotFound => VfsError::NotFound(path.to_string()),
            std::io::ErrorKind::PermissionDenied => VfsError::PermissionDenied(path.to_string()),
            std::io::ErrorKind::AlreadyExists => VfsError::AlreadyExists(path.to_string()),
            _ => VfsError::Io(err),
        }
    }

    fn entry_from_metadata(
        name: String,
        path: VfsPath,
        meta: &std::fs::Metadata,
        symlink_target: Option<String>,
    ) -> Entry {
        let kind = if meta.file_type().is_symlink() {
            EntryKind::Symlink {
                target: symlink_target,
            }
        } else if meta.is_dir() {
            EntryKind::Dir
        } else {
            EntryKind::File
        };

        let is_hidden = is_hidden_entry(&name, meta);
        let permissions = extract_permissions(meta);

        Entry {
            name,
            path,
            kind,
            size: if meta.is_dir() { 0 } else { meta.len() },
            modified: meta.modified().ok(),
            permissions,
            is_hidden,
        }
    }
}

#[cfg(unix)]
fn extract_permissions(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode())
}

#[cfg(not(unix))]
fn extract_permissions(_meta: &std::fs::Metadata) -> Option<u32> {
    None
}

#[cfg(windows)]
fn is_hidden_entry(name: &str, meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
    name.starts_with('.') || (meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN) != 0
}

#[cfg(not(windows))]
fn is_hidden_entry(name: &str, _meta: &std::fs::Metadata) -> bool {
    name.starts_with('.')
}

#[async_trait]
impl FileSystem for LocalFs {
    fn scheme(&self) -> Protocol {
        Protocol::Local
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            supports_resume: true,
            supports_server_side_move: true,
            supports_permissions: cfg!(unix),
            supports_symlinks: true,
        }
    }

    async fn roots(&self) -> Result<Vec<VfsPath>, VfsError> {
        let mut out = Vec::new();
        #[cfg(windows)]
        {
            for letter in b'A'..=b'Z' {
                let drive = format!("{}:\\", letter as char);
                if Path::new(&drive).exists() {
                    out.push(VfsPath::local(drive));
                }
            }
        }
        #[cfg(not(windows))]
        {
            out.push(VfsPath::local("/"));
            for candidate in ["/mnt", "/media", "/Volumes"] {
                if Path::new(candidate).is_dir() {
                    out.push(VfsPath::local(candidate));
                }
            }
        }
        Ok(out)
    }

    async fn list_dir(&self, path: &VfsPath) -> Result<Vec<Entry>, VfsError> {
        let mut rd = fs::read_dir(path.to_path_buf())
            .await
            .map_err(|e| Self::map_io_err(path, e))?;

        let mut entries = Vec::new();
        while let Some(item) = rd
            .next_entry()
            .await
            .map_err(|e| Self::map_io_err(path, e))?
        {
            let item_path = item.path();
            let name = item.file_name().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(&item_path)
                .await
                .map_err(|e| Self::map_io_err(path, e))?;
            let symlink_target = if meta.file_type().is_symlink() {
                fs::read_link(&item_path)
                    .await
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned())
            } else {
                None
            };
            entries.push(Self::entry_from_metadata(
                name,
                VfsPath::local(item_path),
                &meta,
                symlink_target,
            ));
        }

        entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    async fn stat(&self, path: &VfsPath) -> Result<Entry, VfsError> {
        let pb = path.to_path_buf();
        let meta = fs::symlink_metadata(&pb)
            .await
            .map_err(|e| Self::map_io_err(path, e))?;
        let symlink_target = if meta.file_type().is_symlink() {
            fs::read_link(&pb)
                .await
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };
        let name = path
            .file_name()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| path.as_str().to_string());
        Ok(Self::entry_from_metadata(
            name,
            path.clone(),
            &meta,
            symlink_target,
        ))
    }

    async fn mkdir(&self, path: &VfsPath) -> Result<(), VfsError> {
        fs::create_dir(path.to_path_buf())
            .await
            .map_err(|e| Self::map_io_err(path, e))
    }

    async fn remove(&self, path: &VfsPath, recursive: bool) -> Result<(), VfsError> {
        let pb = path.to_path_buf();
        let meta = fs::symlink_metadata(&pb)
            .await
            .map_err(|e| Self::map_io_err(path, e))?;

        if meta.is_dir() {
            if recursive {
                fs::remove_dir_all(&pb)
                    .await
                    .map_err(|e| Self::map_io_err(path, e))
            } else {
                fs::remove_dir(&pb)
                    .await
                    .map_err(|e| Self::map_io_err(path, e))
            }
        } else {
            fs::remove_file(&pb)
                .await
                .map_err(|e| Self::map_io_err(path, e))
        }
    }

    async fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError> {
        fs::rename(from.to_path_buf(), to.to_path_buf())
            .await
            .map_err(|e| Self::map_io_err(from, e))
    }

    async fn open_read(&self, path: &VfsPath, offset: u64) -> Result<BoxAsyncRead, VfsError> {
        let mut file = fs::File::open(path.to_path_buf())
            .await
            .map_err(|e| Self::map_io_err(path, e))?;
        if offset > 0 {
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(|e| Self::map_io_err(path, e))?;
        }
        Ok(Box::pin(file))
    }

    async fn open_write(
        &self,
        path: &VfsPath,
        _total_size: Option<u64>,
        offset: u64,
    ) -> Result<BoxAsyncWrite, VfsError> {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true);
        if offset == 0 {
            opts.truncate(true);
        }
        let mut file = opts
            .open(path.to_path_buf())
            .await
            .map_err(|e| Self::map_io_err(path, e))?;
        if offset > 0 {
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(|e| Self::map_io_err(path, e))?;
        }
        Ok(Box::pin(file))
    }

    async fn disconnect(&self) -> Result<(), VfsError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn test_local_roots_non_empty() {
        let fs = LocalFs::new();
        let roots = fs.roots().await.expect("roots should succeed");
        assert!(!roots.is_empty());
        assert!(roots.iter().all(|r| r.is_local()));
    }

    #[tokio::test]
    async fn test_local_crud_and_recursive_remove() {
        let tmp = TempDir::new().unwrap();
        let root = VfsPath::local(tmp.path());
        let fs = LocalFs::new();

        let dir = root.join("sub");
        fs.mkdir(&dir).await.unwrap();

        let file = dir.join("hello.txt");
        let mut w = fs.open_write(&file, Some(5), 0).await.unwrap();
        w.write_all(b"hello").await.unwrap();
        w.shutdown().await.unwrap();

        let st = fs.stat(&file).await.unwrap();
        assert!(st.is_file());
        assert_eq!(st.size, 5);
        assert_eq!(st.name, "hello.txt");

        let items = fs.list_dir(&dir).await.unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "hello.txt");

        let renamed = dir.join("renamed.txt");
        fs.rename(&file, &renamed).await.unwrap();
        assert!(matches!(fs.stat(&file).await, Err(VfsError::NotFound(_))));
        assert!(fs.stat(&renamed).await.is_ok());

        // Non-recursive remove on non-empty dir must fail
        assert!(fs.remove(&dir, false).await.is_err());
        // Recursive remove succeeds
        fs.remove(&dir, true).await.unwrap();
        assert!(matches!(fs.stat(&dir).await, Err(VfsError::NotFound(_))));
    }

    #[tokio::test]
    async fn test_local_offset_read_and_write() {
        let tmp = TempDir::new().unwrap();
        let file = VfsPath::local(tmp.path()).join("data.bin");
        let fs = LocalFs::new();

        let mut w = fs.open_write(&file, Some(11), 0).await.unwrap();
        w.write_all(b"hello world").await.unwrap();
        w.shutdown().await.unwrap();

        let mut r = fs.open_read(&file, 6).await.unwrap();
        let mut tail = String::new();
        r.read_to_string(&mut tail).await.unwrap();
        assert_eq!(tail, "world");

        let mut w2 = fs.open_write(&file, None, 6).await.unwrap();
        w2.write_all(b"rust!").await.unwrap();
        w2.shutdown().await.unwrap();

        let mut r2 = fs.open_read(&file, 0).await.unwrap();
        let mut full = String::new();
        r2.read_to_string(&mut full).await.unwrap();
        assert_eq!(full, "hello rust!");
    }
}
