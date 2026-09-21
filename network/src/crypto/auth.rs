use std::{error::Error, fmt, net::SocketAddr};

use crate::common::DynError;

use bytes::Bytes;
#[cfg(test)]
use mockall::automock;

/// Authentication model that ensures a peer can only send messages to and receive them from other
/// trusted peers.
#[cfg_attr(test, automock)]
pub trait Authenticator: Send + Sync + 'static {
    /// Returns `true` if the given address corresponds to a trusted peer, `false` otherwise.
    fn is_trusted(&self, addr: SocketAddr) -> bool;

    /// Signs the given message with this authenticator's private key, then returns a new sequence
    /// of bytes containing the same message alongside its signature.
    fn sign_message(&self, data: Bytes) -> Result<Bytes, AuthError>;

    /// Verifies the signature of the given message against the given sender, then returns the same
    /// message but without its signature.
    fn verify_message(&self, data: Bytes, from: SocketAddr) -> Result<Bytes, AuthError>;

    fn signature_bytes(&self) -> usize;
}

#[derive(Debug)]
pub enum AuthError {
    UnknownAddress(SocketAddr),
    SigningFailed(DynError),
    VerificationFailed(DynError),
}

impl Error for AuthError {}
impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::UnknownAddress(addr) => write!(f, "Unknown address: {addr}"),
            AuthError::SigningFailed(e) => write!(f, "Failed to sign message: {e}"),
            AuthError::VerificationFailed(e) => write!(f, "Failed to verify signature: {e}"),
        }
    }
}
