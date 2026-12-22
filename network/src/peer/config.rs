use std::{error::Error, fmt::Display, net::SocketAddr, sync::Arc, time::Duration};

use crate::crypto::auth::Authenticator;

/// Configuration values for [`PeerSender`] and [`PeerReceiver`] implementations.
pub struct PeerConfig<A: Authenticator> {
    pub bind_addr: SocketAddr,
    pub auth: Arc<A>,
    pub send_channel_size_per_peer: usize,
    pub recv_channel_size: usize,
    pub connection_timeout: Duration,
    pub retry_interval: Duration,
}

/// Builder for [`PeerConfig`].
#[derive(Default)]
pub struct PeerConfigBuilder<A: Authenticator> {
    bind_addr: Option<SocketAddr>,
    auth: Option<Arc<A>>,
    send_channel_size_per_peer: usize,
    recv_channel_size: usize,
    connection_timeout: Duration,
    retry_interval: Duration,
}

#[derive(Debug)]
pub enum PeerConfigError {
    BindAddressMissing,
    AuthenticatorMissing,
}

impl<A: Authenticator> PeerConfig<A> {
    /// Creates a new builder for constructing a `PeerConfig` value.
    ///
    /// Defaults:
    /// - `send_channel_size_per_peer`: 50
    /// - `recv_channel_size`: 100
    /// - `connection_timeout`: 1s
    /// - `retry_interval`: 100ms
    #[must_use]
    pub fn builder() -> PeerConfigBuilder<A> {
        PeerConfigBuilder::new()
    }
}

impl<A: Authenticator> PeerConfigBuilder<A> {
    #[must_use]
    pub fn new() -> Self {
        const SEND_CHANNEL_SIZE: usize = 50;
        const RECV_CHANNEL_SIZE: usize = 100;
        const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);
        const RETRY_INTERVAL: Duration = Duration::from_millis(100);

        Self {
            bind_addr: None,
            auth: None,
            send_channel_size_per_peer: SEND_CHANNEL_SIZE,
            recv_channel_size: RECV_CHANNEL_SIZE,
            connection_timeout: CONNECTION_TIMEOUT,
            retry_interval: RETRY_INTERVAL,
        }
    }

    /// Address this peer should be bound to.
    #[must_use]
    pub fn bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = Some(addr);
        self
    }

    /// Authenticator containing this peer's private key and the sets of trusted nodes.
    #[must_use]
    pub fn authenticator(mut self, auth: Arc<A>) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Sets the receiver channel size for backpressure.
    ///
    /// # Panics
    ///
    /// Will panic if the given value is 0.
    #[must_use]
    pub fn recv_channel_size(mut self, size: usize) -> Self {
        assert!(size > 0);
        self.recv_channel_size = size;
        self
    }

    /// Sets how long the peer should wait before timing out when establishing a new connnection.
    #[must_use]
    pub fn connection_timeout(mut self, timeout: Duration) -> Self {
        self.connection_timeout = timeout;
        self
    }

    /// Sets how often the peer should retry sending undelivered messages.
    #[must_use]
    pub fn retry_interval(mut self, interval: Duration) -> Self {
        self.retry_interval = interval;
        self
    }

    /// Sets how big the buffer for sending messages should be for each known peer.
    /// If the buffer for a peer is full, all new messages will be dropped until the
    /// buffer is emptied.
    ///
    /// # Panics
    ///
    /// Will panic if the given value is 0.
    #[must_use]
    pub fn send_channel_size_per_peer(mut self, size: usize) -> Self {
        assert!(size > 0);
        self.send_channel_size_per_peer = size;
        self
    }

    /// Consumes this builder and creates a `PeerConfig`.
    ///
    /// # Errors
    ///
    /// This function will return an error if any of the mandatory parameters are missing.
    pub fn build(self) -> Result<PeerConfig<A>, PeerConfigError> {
        let Some(bind_addr) = self.bind_addr else {
            return Err(PeerConfigError::BindAddressMissing);
        };
        let Some(auth) = self.auth else {
            return Err(PeerConfigError::AuthenticatorMissing);
        };
        Ok(PeerConfig {
            bind_addr,
            auth,
            recv_channel_size: self.recv_channel_size,
            connection_timeout: self.connection_timeout,
            retry_interval: self.retry_interval,
            send_channel_size_per_peer: self.send_channel_size_per_peer,
        })
    }
}

impl Error for PeerConfigError {}
impl Display for PeerConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerConfigError::BindAddressMissing => write!(f, "Bind address not set"),
            PeerConfigError::AuthenticatorMissing => write!(f, "Authenticator not set"),
        }
    }
}

impl<A: Authenticator> Clone for PeerConfig<A> {
    fn clone(&self) -> Self {
        Self {
            bind_addr: self.bind_addr,
            auth: self.auth.clone(),
            recv_channel_size: self.recv_channel_size,
            connection_timeout: self.connection_timeout,
            retry_interval: self.retry_interval,
            send_channel_size_per_peer: self.send_channel_size_per_peer,
        }
    }
}
