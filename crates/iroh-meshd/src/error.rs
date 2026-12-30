//! Unified error type for `iroh-meshd`.

use std::fmt;

use iroh_swarm::SwarmError;
use iroh_transport::TransportError;
use iroh_vault::VaultError;

/// Result alias for `iroh-meshd` operations.
pub type Result<T> = std::result::Result<T, MeshError>;

/// Errors produced by the Iroh mesh messaging, file transfer, swarm, and IPC engine.
#[derive(Debug)]
pub enum MeshError {
    Io(std::io::Error),
    Vault(VaultError),
    Swarm(SwarmError),
    Transport(TransportError),
    Protocol(String),
    InvalidInput(String),
    NotFound(String),
    PeerUnreachable(String),
    VerificationFailed(String),
    Iroh(String),
    Serialization(String),
    Timeout(String),
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MeshError::Io(e) => write!(f, "I/O error: {e}"),
            MeshError::Vault(e) => write!(f, "vault error: {e}"),
            MeshError::Swarm(e) => write!(f, "swarm error: {e}"),
            MeshError::Transport(e) => write!(f, "transport error: {e}"),
            MeshError::Protocol(msg) => write!(f, "protocol error: {msg}"),
            MeshError::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            MeshError::NotFound(msg) => write!(f, "not found: {msg}"),
            MeshError::PeerUnreachable(msg) => write!(f, "peer unreachable: {msg}"),
            MeshError::VerificationFailed(msg) => write!(f, "verification failed: {msg}"),
            MeshError::Iroh(msg) => write!(f, "iroh endpoint error: {msg}"),
            MeshError::Serialization(msg) => write!(f, "serialization error: {msg}"),
            MeshError::Timeout(msg) => write!(f, "timeout: {msg}"),
        }
    }
}

impl std::error::Error for MeshError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MeshError::Io(e) => Some(e),
            MeshError::Vault(e) => Some(e),
            MeshError::Swarm(e) => Some(e),
            MeshError::Transport(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for MeshError {
    fn from(value: std::io::Error) -> Self {
        MeshError::Io(value)
    }
}

impl From<VaultError> for MeshError {
    fn from(value: VaultError) -> Self {
        MeshError::Vault(value)
    }
}

impl From<SwarmError> for MeshError {
    fn from(value: SwarmError) -> Self {
        MeshError::Swarm(value)
    }
}

impl From<TransportError> for MeshError {
    fn from(value: TransportError) -> Self {
        MeshError::Transport(value)
    }
}

impl From<serde_json::Error> for MeshError {
    fn from(value: serde_json::Error) -> Self {
        MeshError::Serialization(value.to_string())
    }
}
