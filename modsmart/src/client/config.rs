use std::{error::Error, fmt::Display, sync::Arc};

use network::crypto::auth::Authenticator;

/// Contains ID and private key.
pub struct ClientConfig<A: Authenticator> {
    pub(super) auth: Arc<A>,
}

/// Builder for [`ClientConfig`].
#[derive(Default)]
pub struct ClientConfigBuilder<A: Authenticator> {
    auth: Option<Arc<A>>,
}

#[derive(Debug)]
pub enum ClientConfigError {
    AuthenticatorMissing,
}

impl<A: Authenticator> ClientConfig<A> {
    /// Creates a new builder for constructing a `ReplicaConfig` value.
    #[must_use]
    pub fn builder() -> ClientConfigBuilder<A> {
        ClientConfigBuilder::new()
    }
}

impl<A: Authenticator> ClientConfigBuilder<A> {
    /// Creates a new `ClientConfigBuilder`.
    #[must_use]
    pub fn new() -> Self {
        Self { auth: None }
    }

    /// Authenticator containing this client's private key and the set of trusted replicas.
    #[must_use]
    pub fn authenticator(mut self, auth: Arc<A>) -> Self {
        self.auth = Some(auth);
        self
    }

    /// Consumes this builder and creates a `ClientConfig`.
    ///
    /// # Errors
    ///
    /// This function will return an error if any of the mandatory parameters are missing.
    pub fn build(self) -> Result<ClientConfig<A>, ClientConfigError> {
        let Some(auth) = self.auth else {
            return Err(ClientConfigError::AuthenticatorMissing);
        };
        Ok(ClientConfig { auth })
    }
}

impl Error for ClientConfigError {}
impl Display for ClientConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientConfigError::AuthenticatorMissing => write!(f, "Authenticator not set"),
        }
    }
}
