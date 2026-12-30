use std::fmt;
use std::path::PathBuf;

/// Errors returned by [`crate::Vault`] operations.
#[derive(Debug)]
pub enum VaultError {
    /// Underlying filesystem I/O error.
    Io(std::io::Error),
    /// Provided passphrase or device key failed to unlock the vault sentinel.
    InvalidPassphrase,
    /// Vault metadata or ciphertext failed authentication (tampered or wrong key).
    Tampered,
    /// Vault file format or metadata is malformed.
    CorruptData(String),
    /// Invalid namespace, key, or blob identifier.
    InvalidName(String),
    /// A symlink was encountered inside the vault directory and rejected.
    SymlinkRejected(PathBuf),
    /// Directory or file permissions violated vault security requirements.
    InsecurePermissions { path: PathBuf, mode: u32 },
    /// Vault was opened with a mode that does not match its `vault.meta`.
    ModeMismatch { expected: String, actual: String },
    /// JSON serialization or deserialization failed.
    Serialization(String),
    /// Cryptographic primitive or CSPRNG error.
    Crypto(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "vault I/O error: {err}"),
            Self::InvalidPassphrase => write!(f, "invalid vault passphrase or key"),
            Self::Tampered => write!(f, "vault record authentication failed (tampered ciphertext)"),
            Self::CorruptData(msg) => write!(f, "corrupt vault data: {msg}"),
            Self::InvalidName(msg) => write!(f, "invalid vault identifier: {msg}"),
            Self::SymlinkRejected(path) => {
                write!(f, "refusing to follow symlink in vault: {}", path.display())
            }
            Self::InsecurePermissions { path, mode } => write!(
                f,
                "insecure permissions {:04o} on vault path {}",
                mode,
                path.display()
            ),
            Self::ModeMismatch { expected, actual } => write!(
                f,
                "vault unlock mode mismatch: expected {expected}, found {actual}"
            ),
            Self::Serialization(msg) => write!(f, "vault serialization error: {msg}"),
            Self::Crypto(msg) => write!(f, "vault cryptographic error: {msg}"),
        }
    }
}

impl std::error::Error for VaultError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for VaultError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

pub type Result<T> = std::result::Result<T, VaultError>;
