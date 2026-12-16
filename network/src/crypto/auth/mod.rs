pub mod standard_auth;

use std::{error::Error, fmt, net::SocketAddr};

use crate::{common::DynError, crypto::signing::PrivateKey, trust::Trusted};

use bytes::Bytes;
#[cfg(test)]
use mockall::automock;

/// Authentication model that ensures a peer can only communicate with other trusted peers via
/// digital signatures.
/// How authentication is enforced depends on the specific implementation of this trait.
#[cfg_attr(test, automock)]
pub trait Authenticator: Send + Sync + 'static {
    /// Returns `true` if the given address belongs to a trusted peer, `false` otherwise.
    fn is_trusted(&self, addr: SocketAddr) -> bool;

    /// Signs the given message and returns it alongside its signature. Whether additional data is
    /// embedded into the message depends on implementation.
    ///
    /// # Errors
    ///
    /// Will return an error if signature creation fails.
    fn sign_message(&self, data: Bytes) -> Result<Bytes, AuthError>;

    /// Verifies the signature of the given message (which is assumed to have been signed using
    /// [`Authenticator::sign_message`]) and, if validation succeeds, returns the message stripped
    /// of its signature alongside the sender address. Any additional data that may have been added
    /// to the message by `sign_message` is also removed.
    ///
    /// # Errors
    ///
    /// Will return an error if the given message does not include a valid signature.
    fn verify_message(&self, data: Bytes) -> Result<(Bytes, SocketAddr), AuthError>;

    /// Returns the set of trusted clients known to this `Authenticator`.
    fn clients(&self) -> &Trusted;

    /// Returns the set of trusted replicas known to this `Authenticator`.
    fn replicas(&self) -> &Trusted;

    /// Returns the private key used by this `Authenticator` for signing messages.
    fn private_key(&self) -> &PrivateKey;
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
