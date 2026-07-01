use core::fmt;
use std::{error::Error, net::SocketAddr};

#[cfg(test)]
use mockall::automock;
use tokio::task::JoinHandle;

/// P2P network node that can send and receive messages.
#[cfg_attr(test, automock)]
pub trait Peer {
    /// Makes a non-blocking attempt at connecting to the given peer and sending it a message.
    /// Returns a [`JoinHandle`] that can optionally be awaited to check for errors.
    ///
    /// # Errors
    ///
    /// This function will return an error if it's not possible to establish a connection to the
    /// given peer or if the message cannot be sent for reasons that depend on the underlying
    /// transport protocol.
    fn send(&self, to: SocketAddr, hostname: &str, msg: Message) -> SendResultHandle;

    /// Makes a non-blocking attempt at connecting to each of the given peers and sending them a
    /// message.
    /// Returns a list of [`JoinHandle`]s that can optionally be awaited to check for errors.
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
pub type SendResultHandle = JoinHandle<Result<(), TaskError>>;
pub type BroadcastResultHandle = Vec<SendResultHandle>;

pub type TaskError = Box<dyn Error + Send + Sync>;

#[derive(Debug)]
pub struct ConnectionError(pub SocketAddr);
impl Error for ConnectionError {}
impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Failed to connect to {}", self.0)
    }
}
