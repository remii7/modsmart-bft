use core::fmt;
use std::{error::Error, net::SocketAddr};

use tokio::{sync::mpsc, task::JoinHandle};

use crate::crypto::signing::CertificateDer;

/// P2P node that can both send and receive messages.
pub trait Peer: PeerSender + PeerReceiver {}

/// Network node that can send messages over the network.
pub trait PeerSender {
    /// Makes a non-blocking attempt at connecting to the given peer and sending it a message.
    /// Returns a [`JoinHandle`] that can optionally be awaited to check for errors.
    ///
    /// # Errors
    ///
    /// This function will return an error if it's not possible to establish a connection to the
    /// given peer or if the message cannot be sent for reasons that depend on the underlying
    /// transport protocol.
    fn send(&self, to: SocketAddr, data: Vec<u8>) -> SendResultHandle;

    /// Makes a non-blocking attempt at connecting to each of the given peers and sending them a
    /// message.
    /// Returns a list of [`JoinHandle`]s that can optionally be awaited to check for errors.
    fn broadcast(&self, peers: &[SocketAddr], data: &[u8]) -> BroadcastResultHandle;

    /// Returns the local address this peer's endpoint is bound to.
    fn address(&self) -> SocketAddr;
}

/// Network node that can receive messages from the network.
pub trait PeerReceiver {
    /// Returns the receiver channel on which other peers' incoming messages will be routed to.
    fn rx(&mut self) -> &mut mpsc::Receiver<Message>;
}

/// Message received from a peer. Its contents are in a serialized format established by the
/// application. The certificate uniquely identifies the sender.
pub struct Message {
    pub data: Vec<u8>,
    pub source: CertificateDer<'static>,
}

pub type SendResultHandle = JoinHandle<Result<(), TaskError>>;
pub type BroadcastResultHandle = Vec<SendResultHandle>;
pub type TaskError = Box<dyn Error + Send + Sync>;

impl Message {
    #[must_use]
    pub fn new(data: Vec<u8>, source: CertificateDer<'static>) -> Self {
        Self { data, source }
    }
}

#[derive(Debug)]
pub enum TaskErrorType {
    UnknownPeer(SocketAddr),
    ConnectionFailed(SocketAddr),
}

impl Error for TaskErrorType {}
impl fmt::Display for TaskErrorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TaskErrorType::UnknownPeer(addr) => write!(f, "Unknown address: {addr}"),
            TaskErrorType::ConnectionFailed(addr) => write!(f, "Failed to connect to {addr}"),
        }
    }
}
