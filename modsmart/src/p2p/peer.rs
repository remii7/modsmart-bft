use core::fmt;
use std::{error::Error, net::SocketAddr, pin::Pin};

#[cfg(test)]
use mockall::automock;

/// P2P network node that can send and receive messages.
#[cfg_attr(test, automock)]
pub trait Peer {
    /// Sends a message to the given peer.
    /// `await` once to start sending, then optionally await on the returned
    /// `SendResultHandle` to check for delivery errors.
    ///
    /// # Errors
    ///
    /// This function will return an error if communication is impossible (e.g.
    /// no connection can be established with the given recipient). The result
    /// of `SendResultHandle` depends on the underlying transport protocol.
    fn send(
        &self, to: SocketAddr, hostname: &str, msg: Message,
    ) -> Result<SendResultHandle, TaskError>;

    /// Broadcasts the given message to all peers with which a connection has
    /// been established via `connect`.
    /// Returns a list of [`SendResultHandle`], one for each given peer, that can then be checked
    /// for errors.
    fn broadcast(
        &self, peers: &[SocketAddr], hostname: &str, data: Message,
    ) -> BroadcastResultHandle;

    /// Returns the local address this peer's endpoint is bound to.
    fn address(&self) -> SocketAddr;
}

pub struct MessageWithSource {
    pub data: Message,
    pub source: SocketAddr,
}

pub type Message = Vec<u8>;
pub type SendResultHandle = Pin<Box<dyn Future<Output = Result<(), TaskError>> + Send>>;
pub type BroadcastResultHandle = Vec<Result<SendResultHandle, TaskError>>;

pub type TaskError = Box<dyn Error + Send + Sync>;

#[derive(Debug)]
pub struct ConnectionError(pub SocketAddr);
impl Error for ConnectionError {}
impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Failed to connect to {}", self.0)
    }
}
