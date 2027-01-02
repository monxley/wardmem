//! Private file modes and advisory locks for vault data.

use std::fs::{self, File, OpenOptions};
use std::path::Path;

use crate::error::Result;

pub fn set_private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.exists() {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
    }
    let _ = path;
    Ok(())
}

pub fn open_private_append(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    set_private(path)?;
    Ok(file)
}

pub fn open_private_write(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    set_private(path)?;
    Ok(file)
}

/// Exclusive advisory lock held for the lifetime of the guard.
pub struct FileLock {
    file: File,
}

impl FileLock {
    pub fn exclusive(path: &Path) -> Result<Self> {
        loop {
            if let Some(lock) = Self::try_exclusive_inner(path, false)? {
                return Ok(lock);
            }
        }
    }

    pub fn try_exclusive(path: &Path) -> Result<Option<Self>> {
        Self::try_exclusive_inner(path, true)
    }

    fn try_exclusive_inner(path: &Path, nonblocking: bool) -> Result<Option<Self>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        set_private(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let flags = if nonblocking {
                libc::LOCK_EX | libc::LOCK_NB
            } else {
                libc::LOCK_EX
            };
            let rc = unsafe { libc::flock(file.as_raw_fd(), flags) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if nonblocking && err.kind() == std::io::ErrorKind::WouldBlock {
                    return Ok(None);
                }
                return Err(err.into());
            }
            if !same_inode(&file, path)? {
                return Ok(None);
            }
        }
        Ok(Some(Self { file }))
    }

    /// Remove the lock file while this guard still holds the flock.
    pub fn unlink_held(self, path: &Path) -> Result<()> {
        let _ = fs::remove_file(path);
        drop(self);
        Ok(())
    }
}

#[cfg(unix)]
fn same_inode(file: &File, path: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let held = file.metadata()?;
    let current = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };
    Ok(held.dev() == current.dev() && held.ino() == current.ino())
}

impl Drop for FileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}
