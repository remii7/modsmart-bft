use std::{error::Error, fmt::Display};

use network::crypto::signing::PrivateKey;

use crate::common::NodeId;

/// Contains ID and private key.
pub struct ClientConfig {
    pub(super) id: NodeId,
    pub(super) private_key: PrivateKey,
}

/// Builder for [`ClientConfig`].
#[derive(Default)]
pub struct ClientConfigBuilder {
    id: Option<NodeId>,
    private_key: Option<PrivateKey>,
}

#[derive(Debug)]
pub enum ClientConfigError {
    IdMissing,
    PrivateKeyMissing,
}

impl ClientConfigBuilder {
    /// Creates a new `ClientConfigBuilder`.
    #[must_use]
    pub fn new() -> Self {
        Self { id: None, private_key: None }
    }

    /// Numeric ID that uniquely identifies this client.
    #[must_use]
    pub fn id(mut self, id: NodeId) -> Self {
        self.id = Some(id);
        self
    }

    /// Private key that will be used to sign requests. Trusted replicas need to have access to
    /// the corresponding public key for validation purposes.
    #[must_use]
    pub fn private_key(mut self, key: PrivateKey) -> Self {
        self.private_key = Some(key);
        self
    }

    /// Consumes this builder and creates a `ClientConfig`.
    ///
    /// # Errors
    ///
    /// This function will return an error if a private key was not supplied beforehand.
    pub fn build(self) -> Result<ClientConfig, ClientConfigError> {
        let Some(id) = self.id else {
            return Err(ClientConfigError::IdMissing);
        };
        let Some(private_key) = self.private_key else {
            return Err(ClientConfigError::PrivateKeyMissing);
        };
        Ok(ClientConfig { id, private_key })
    }
}

impl Error for ClientConfigError {}
impl Display for ClientConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientConfigError::IdMissing => write!(f, "ID not set"),
            ClientConfigError::PrivateKeyMissing => write!(f, "Private key not set"),
        }
    }
}
