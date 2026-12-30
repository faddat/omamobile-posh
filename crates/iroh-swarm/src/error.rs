use std::fmt;

/// Errors returned by `iroh-swarm` sealing, storage, and protocol operations.
#[derive(Debug)]
pub enum SwarmError {
    /// Local encrypted vault error.
    Vault(iroh_vault::VaultError),
    /// Cryptographic seal/open, key conversion, or CSPRNG error.
    Crypto(String),
    /// Ed25519 signature or sender binding verification failed.
    InvalidSignature(String),
    /// Envelope is addressed to a different recipient.
    RecipientMismatch,
    /// Invalid envelope, request, or mailbox identifier.
    InvalidInput(String),
    /// Mailbox quota (per-recipient count or total bytes) exceeded.
    QuotaExceeded(String),
    /// Peer attempted to access a mailbox that does not match its authenticated `EndpointId`.
    Unauthorized(String),
    /// Remote swarm node returned a protocol error.
    Remote { code: String, message: String },
    /// QUIC connection, stream, or framing error.
    Transport(String),
    /// Serialization or deserialization error.
    Serialization(String),
    /// Operation timed out.
    Timeout,
}

impl fmt::Display for SwarmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault(err) => write!(f, "swarm vault error: {err}"),
            Self::Crypto(msg) => write!(f, "swarm crypto error: {msg}"),
            Self::InvalidSignature(msg) => write!(f, "swarm signature error: {msg}"),
            Self::RecipientMismatch => write!(f, "envelope recipient tag does not match key"),
            Self::InvalidInput(msg) => write!(f, "invalid swarm input: {msg}"),
            Self::QuotaExceeded(msg) => write!(f, "swarm mailbox quota exceeded: {msg}"),
            Self::Unauthorized(msg) => write!(f, "unauthorized swarm access: {msg}"),
            Self::Remote { code, message } => {
                write!(f, "remote swarm error ({code}): {message}")
            }
            Self::Transport(msg) => write!(f, "swarm transport error: {msg}"),
            Self::Serialization(msg) => write!(f, "swarm serialization error: {msg}"),
            Self::Timeout => write!(f, "swarm operation timed out"),
        }
    }
}

impl std::error::Error for SwarmError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Vault(err) => Some(err),
            _ => None,
        }
    }
}

impl From<iroh_vault::VaultError> for SwarmError {
    fn from(err: iroh_vault::VaultError) -> Self {
        Self::Vault(err)
    }
}

pub type Result<T> = std::result::Result<T, SwarmError>;
