pub mod tcp;

use core::fmt;
use std::{error::Error, net::SocketAddr};

use bytes::Bytes;
use tokio::{sync::mpsc, task::JoinHandle};

use crate::common::DynError;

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
    fn send(&self, to: SocketAddr, data: Bytes) -> SendResultHandle;

    /// Makes a non-blocking attempt at connecting to each of the given peers and sending them a
    /// message.
    /// Returns a list of [`JoinHandle`]s that can optionally be awaited to check for errors.
    fn broadcast(&self, peers: &[SocketAddr], data: Bytes) -> BroadcastResultHandle;
}

/// Network node that can receive messages from the network.
pub trait PeerReceiver {
    /// Returns the receiver channel on which other peers' incoming messages will be routed to.
    fn rx(&mut self) -> &mut mpsc::Receiver<Message>;
}

/// Message received from a peer. Its contents are in a serialized format established by the
/// application and also carry a digital signature. The address uniquely identifies the sender.
#[derive(Clone)]
pub struct Message {
    pub data: Bytes,
    pub source: SocketAddr,
}

/// Cancellable handle for a send operation.
pub type SendResultHandle = JoinHandle<Result<(), DynError>>;
/// Sequence of cancellable handles for each send operation invoked by a broadcast.
pub type BroadcastResultHandle = Vec<SendResultHandle>;

impl Message {
    #[must_use]
    pub fn new(data: Bytes, source: SocketAddr) -> Self {
        Self { data, source }
    }
}

#[derive(Debug)]
pub enum PeerError {
    UnknownPeer(SocketAddr),
    ConnectionFailed(SocketAddr),
    ReceiveFailed(String),
}

impl Error for PeerError {}
impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerError::UnknownPeer(addr) => write!(f, "Unknown address: {addr}"),
            PeerError::ConnectionFailed(addr) => write!(f, "Failed to connect to {addr}"),
            PeerError::ReceiveFailed(e) => write!(f, "Failed to receive message: {e}"),
        }
    }
}
