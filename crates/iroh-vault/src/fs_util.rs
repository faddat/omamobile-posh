use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use crate::error::{Result, VaultError};

pub(crate) const DIR_MODE: u32 = 0o700;
pub(crate) const FILE_MODE: u32 = 0o600;

/// Reject symlinks at `path` (if `path` exists) and return its `symlink_metadata`.
pub(crate) fn check_not_symlink(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(VaultError::SymlinkRejected(path.to_path_buf()));
            }
            Ok(Some(meta))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(VaultError::Io(err)),
    }
}

/// Ensure a directory exists, is not a symlink, and has mode `0700` on Unix.
pub(crate) fn ensure_secure_dir(path: &Path) -> Result<()> {
    if let Some(meta) = check_not_symlink(path)? {
        if !meta.is_dir() {
            return Err(VaultError::CorruptData(format!(
                "expected directory at {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            let mode = meta.permissions().mode() & 0o777;
            if mode != DIR_MODE {
                fs::set_permissions(path, fs::Permissions::from_mode(DIR_MODE))?;
                let updated = fs::symlink_metadata(path)?.permissions().mode() & 0o777;
                if updated != DIR_MODE {
                    return Err(VaultError::InsecurePermissions {
                        path: path.to_path_buf(),
                        mode: updated,
                    });
                }
            }
        }
        return Ok(());
    }

    // Create missing parent directories first if needed, then create the target directory
    // explicitly with mode 0700.
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        fs::create_dir_all(parent)?;
    }

    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(DIR_MODE);
    match builder.create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(VaultError::Io(err)),
    }

    // Re-check against races / symlinks and enforce exact mode 0700 regardless of umask.
    let meta = check_not_symlink(path)?
        .ok_or_else(|| VaultError::CorruptData(format!("directory disappeared: {}", path.display())))?;
    if !meta.is_dir() {
        return Err(VaultError::CorruptData(format!(
            "expected directory at {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(DIR_MODE))?;
    }
    Ok(())
}

/// Read an entire file safely without following symlinks.
/// Returns `Ok(None)` if the file does not exist.
pub(crate) fn read_secure_file(path: &Path) -> Result<Option<Vec<u8>>> {
    let Some(meta) = check_not_symlink(path)? else {
        return Ok(None);
    };
    if !meta.is_file() {
        return Err(VaultError::CorruptData(format!(
            "expected regular file at {}",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);

    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(VaultError::Io(err)),
    };

    let mut buf = Vec::with_capacity(meta.len().min(1024 * 1024) as usize);
    file.read_to_end(&mut buf)?;
    Ok(Some(buf))
}

/// Enforce mode `0600` on an existing regular file without following symlinks.
pub(crate) fn enforce_file_mode(path: &Path) -> Result<()> {
    let Some(meta) = check_not_symlink(path)? else {
        return Ok(());
    };
    if !meta.is_file() {
        return Err(VaultError::CorruptData(format!(
            "expected regular file at {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if mode != FILE_MODE {
            fs::set_permissions(path, fs::Permissions::from_mode(FILE_MODE))?;
        }
    }
    Ok(())
}

/// Atomically write `bytes` to `dest` inside the same directory:
/// 1. Create a uniquely named temp file with mode `0600` and `O_NOFOLLOW`.
/// 2. Write all bytes and `sync_all()`.
/// 3. Enforce mode `0600`.
/// 4. Atomically `rename()` over `dest`.
/// 5. Best-effort `sync_all()` on the parent directory.
pub(crate) fn atomic_write_file(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest.parent().ok_or_else(|| {
        VaultError::CorruptData(format!("path has no parent directory: {}", dest.display()))
    })?;
    ensure_secure_dir(parent)?;

    // Reject writing over a symlink destination.
    if let Some(meta) = check_not_symlink(dest)?
        && !meta.is_file()
    {
        return Err(VaultError::CorruptData(format!(
            "destination is not a regular file: {}",
            dest.display()
        )));
    }

    let mut rand_bytes = [0u8; 16];
    getrandom::fill(&mut rand_bytes)
        .map_err(|e| VaultError::Crypto(format!("getrandom failed: {e}")))?;
    let mut suffix = String::with_capacity(32);
    for b in rand_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }

    let tmp_path = parent.join(format!(".tmp.{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(FILE_MODE).custom_flags(libc::O_NOFOLLOW);

    let write_res: Result<()> = (|| {
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            file.set_permissions(fs::Permissions::from_mode(FILE_MODE))?;
        }
        drop(file);
        fs::rename(&tmp_path, dest)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Best-effort parent directory fsync for crash durability.
    if let Ok(dir_file) = File::open(parent) {
        let _ = dir_file.sync_all();
    }

    Ok(())
}

/// Remove a regular file safely without following symlinks.
/// Returns `Ok(true)` if removed, `Ok(false)` if not found.
pub(crate) fn remove_secure_file(path: &Path) -> Result<bool> {
    let Some(meta) = check_not_symlink(path)? else {
        return Ok(false);
    };
    if !meta.is_file() {
        return Err(VaultError::CorruptData(format!(
            "refusing to delete non-regular file at {}",
            path.display()
        )));
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(VaultError::Io(err)),
    }
}
