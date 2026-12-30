use std::{error::Error, fmt::Display, sync::Arc, time::Duration};

use network::keyring::Keyring;

/// Contains ID and private key.
pub struct ClientConfig<K: Keyring> {
    pub(super) ring: Arc<K>,
    pub(super) timeout: Duration,
}

/// Builder for [`ClientConfig`].
#[derive(Default)]
pub struct ClientConfigBuilder<K: Keyring> {
    ring: Option<Arc<K>>,
    timeout: Duration,
}

#[derive(Debug)]
pub enum ClientConfigError {
    KeyringMissing,
}

impl<K: Keyring> ClientConfig<K> {
    /// Creates a new builder for constructing a `ClientConfig` value.
    ///
    /// `timeout` defaults to 3 s.
    #[must_use]
    pub fn builder() -> ClientConfigBuilder<K> {
        ClientConfigBuilder::new()
    }
}

impl<K: Keyring> ClientConfigBuilder<K> {
    /// Creates a new `ClientConfigBuilder`.
    #[must_use]
    pub fn new() -> Self {
        const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3);
        Self { ring: None, timeout: DEFAULT_TIMEOUT }
    }

    /// [`Keyring`] instance containing a client's private key and the set of trusted replicas.
    #[must_use]
    pub fn keyring(mut self, ring: Arc<K>) -> Self {
        self.ring = Some(ring);
        self
    }

    /// Sets how long a client should wait for replies to a request before timing out.
    ///
    /// Defaults to 3 s.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Consumes this builder and creates a `ClientConfig`.
    ///
    /// # Errors
    ///
    /// This function will return an error if any of the mandatory parameters are missing.
    pub fn build(self) -> Result<ClientConfig<K>, ClientConfigError> {
        let Some(ring) = self.ring else {
            return Err(ClientConfigError::KeyringMissing);
        };
        Ok(ClientConfig { ring, timeout: self.timeout })
    }
}

impl Error for ClientConfigError {}
impl Display for ClientConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientConfigError::KeyringMissing => write!(f, "Keyring not set"),
        }
    }
}
