use core::fmt;
use std::{error::Error, net::SocketAddr};

use async_trait::async_trait;
use tokio::sync::oneshot;

#[cfg(test)]
use mockall::automock;

/// P2P network node that can send and receive messages.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait Peer {
    /// Establishes a unidirectional connection between this peer and
    /// `remote_peer`.
    ///
    /// # Errors
    ///
    /// This function will return an error if the connection cannot be
    /// established (e.g. no peer is listening on the given address).
    async fn connect(&self, remote_peer: SocketAddr, hostname: &str) -> Result<(), Box<dyn Error>>;

    /// Sends a message to the given peer.
    /// `await` once to start sending, then optionally await on the returned
    /// `SendResultHandle` to check for delivery errors.
    ///
    /// # Errors
    ///
    /// This function will return an error if communication is impossible (e.g.
    /// no connection has been established with the given recipient). The result
    /// of `SendResultHandle` depends on the underlying transport protocol.
    async fn send(&self, to: SocketAddr, msg: Message) -> Result<SendResultHandle, Box<dyn Error>>;

    /// Broadcasts the given message to all peers with which a connection has
    /// been established via `connect`.
    /// `await` once to start broadcasting, then optionally await on the
    /// returned `BroadcastResultHandle` to check for delivery errors.
    ///
    /// # Errors
    ///
    /// `BroadcastResultHandle` carries a list of `TaskError` instances, one for
    /// each individual send that has failed. If all sends are successful, the
    /// list will be empty.
    async fn broadcast(&self, msg: Message) -> Result<BroadcastResultHandle, Box<dyn Error>>;

    /// Returns the local address this peer's endpoint is bound to.
    fn address(&self) -> SocketAddr;
}

pub struct MessageWithSource {
    pub data: Message,
    pub source: SocketAddr,
}

pub type Message = Vec<u8>;
pub type SendResultHandle = oneshot::Receiver<Result<(), TaskError>>;
pub type BroadcastResultHandle = oneshot::Receiver<Vec<TaskError>>;

pub type TaskError = Box<dyn Error + Send + Sync>;

#[derive(Debug)]
pub struct UnknownPeerError(pub SocketAddr);
impl Error for UnknownPeerError {}
impl fmt::Display for UnknownPeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Unknown peer {}", self.0)
    }
}
