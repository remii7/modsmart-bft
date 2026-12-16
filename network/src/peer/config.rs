use std::{error::Error, fmt::Display, net::SocketAddr, sync::Arc, time::Duration};

use crate::crypto::auth::Authenticator;

/// Configuration values for [`PeerSender`] and [`PeerReceiver`] implementations.
pub struct PeerConfig<A: Authenticator> {
    pub bind_addr: SocketAddr,
    pub auth: Arc<A>,
    pub channel_size: usize,
    pub connection_timeout: Duration,
}

/// Builder for [`PeerConfig`].
#[derive(Default)]
pub struct PeerConfigBuilder<A: Authenticator> {
    bind_addr: Option<SocketAddr>,
    auth: Option<Arc<A>>,
    channel_size: usize,
    connection_timeout: Duration,
}

#[derive(Debug)]
pub enum PeerConfigError {
    BindAddressMissing,
    AuthenticatorMissing,
}

impl<A: Authenticator> PeerConfig<A> {
    /// Creates a new builder for constructing a `PeerConfig` value.
    #[must_use]
    pub fn builder() -> PeerConfigBuilder<A> {
        PeerConfigBuilder::new()
    }
}

impl<A: Authenticator> PeerConfigBuilder<A> {
    #[must_use]
    pub fn new() -> Self {
        const CHANNEL_SIZE: usize = 64;
        const CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);

        Self {
            bind_addr: None,
            auth: None,
            channel_size: CHANNEL_SIZE,
            connection_timeout: CONNECTION_TIMEOUT,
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

    /// Sets the network channel buffer size for backpressure. Defaults to 64.
    #[must_use]
    pub fn channel_size(mut self, size: usize) -> Self {
        self.channel_size = size;
        self
    }

    /// Sets how long the peer should wait before timing out when establishing a new connnection. Defaults to 1s.
    #[must_use]
    pub fn connection_timeout(mut self, timeout: Duration) -> Self {
        self.connection_timeout = timeout;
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
            channel_size: self.channel_size,
            connection_timeout: self.connection_timeout,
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
            channel_size: self.channel_size,
            connection_timeout: self.connection_timeout,
        }
    }
}
