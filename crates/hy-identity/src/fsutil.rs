//! Atomic, private file writes and directory locking.

use crate::{io_err, IdentityError};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Create `dir` (and parents) with owner-only permissions.
pub fn ensure_private_dir(dir: &Path) -> Result<(), IdentityError> {
    fs::create_dir_all(dir).map_err(io_err(dir))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(io_err(dir))?;
    }
    Ok(())
}

/// Write `data` to `path` atomically: temp file in the same directory,
/// owner-only permissions, fsync, rename, fsync of the directory.
pub fn write_private_atomic(path: &Path, data: &[u8]) -> Result<(), IdentityError> {
    let dir = path.parent().ok_or_else(|| IdentityError::Invalid(format!("{} has no parent", path.display())))?;
    ensure_private_dir(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(io_err(dir))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(0o600)).map_err(io_err(path))?;
    }
    tmp.write_all(data).map_err(io_err(path))?;
    tmp.as_file().sync_all().map_err(io_err(path))?;
    tmp.persist(path).map_err(|e| IdentityError::Io { path: path.display().to_string(), source: e.error })?;
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Read a file if it exists.
pub fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, IdentityError> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(IdentityError::Io { path: path.display().to_string(), source: e }),
    }
}

/// An exclusive advisory lock on `<dir>/.lock`, held until dropped.
pub struct DirLock {
    _file: File,
    pub path: PathBuf,
}

impl DirLock {
    pub fn acquire(dir: &Path) -> Result<DirLock, IdentityError> {
        use fs4::fs_std::FileExt;
        ensure_private_dir(dir)?;
        let path = dir.join(".lock");
        let file = fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&path).map_err(io_err(&path))?;
        file.lock_exclusive().map_err(io_err(&path))?;
        Ok(DirLock { _file: file, path })
    }
}

/// Move `path` aside to `<path>.bak-<unix seconds>` and return the new name.
pub fn back_up(path: &Path) -> Result<Option<PathBuf>, IdentityError> {
    if !path.exists() {
        return Ok(None);
    }
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".bak-{ts}-{}", crate::random_hex(3)));
    let dst = path.with_file_name(name);
    fs::rename(path, &dst).map_err(io_err(path))?;
    Ok(Some(dst))
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
