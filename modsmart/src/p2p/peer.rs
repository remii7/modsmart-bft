use core::fmt;
use std::{error::Error, net::SocketAddr};

#[cfg(test)]
use mockall::automock;
use tokio::{sync::mpsc, task::JoinHandle};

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
    fn send(&self, to: Contact, data: Vec<u8>) -> SendResultHandle;

    /// Makes a non-blocking attempt at connecting to each of the given peers and sending them a
    /// message.
    /// Returns a list of [`JoinHandle`]s that can optionally be awaited to check for errors.
    fn broadcast(&self, peers: &[Contact], data: &[u8]) -> BroadcastResultHandle;

    /// Returns the local address this peer's endpoint is bound to.
    fn address(&self) -> SocketAddr;

    /// Returns the receiver channel on which other peers' incoming messages will be routed to.
    fn rx(&mut self) -> &mut mpsc::Receiver<Message>;
}

pub struct Message {
    pub data: Vec<u8>,
    pub source: SocketAddr,
}

pub type Hostname = String;

#[derive(Clone)]
pub struct Contact {
    pub address: SocketAddr,
    pub hostname: Hostname,
}

pub type SendResultHandle = JoinHandle<Result<(), TaskError>>;
pub type BroadcastResultHandle = Vec<SendResultHandle>;
pub type TaskError = Box<dyn Error + Send + Sync>;

impl Contact {
    #[must_use]
    pub fn new(address: SocketAddr, hostname: Hostname) -> Self {
        Self { address, hostname }
    }
}

#[derive(Debug)]
pub struct ConnectionError(pub SocketAddr);
impl Error for ConnectionError {}
impl fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Failed to connect to {}", self.0)
    }
}
