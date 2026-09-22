use std::{error::Error, fmt::Display, sync::Arc};

use network::{crypto::signing::PrivateKey, trust::Trusted};

use crate::common::NodeId;

/// Contains ID and private key.
pub struct ClientConfig {
    pub(super) id: NodeId,
    pub(super) private_key: PrivateKey,
    pub(super) replicas: Arc<Trusted>,
}

/// Builder for [`ClientConfig`].
#[derive(Default)]
pub struct ClientConfigBuilder {
    id: Option<NodeId>,
    private_key: Option<PrivateKey>,
    replicas: Option<Trusted>,
}

#[derive(Debug)]
pub enum ClientConfigError {
    IdMissing,
    PrivateKeyMissing,
    ReplicasMissing,
}

impl ClientConfig {
    /// Creates a new builder for constructing a `ReplicaConfig` value.
    #[must_use]
    pub fn builder() -> ClientConfigBuilder {
        ClientConfigBuilder::new()
    }
}

impl ClientConfigBuilder {
    /// Creates a new `ClientConfigBuilder`.
    #[must_use]
    pub fn new() -> Self {
        Self { id: None, private_key: None, replicas: None }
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

    /// Set of replicas the client will send requests to and receive replies from.
    #[must_use]
    pub fn trusted_replicas(mut self, replicas: Trusted) -> Self {
        self.replicas = Some(replicas);
        self
    }

    /// Consumes this builder and creates a `ClientConfig`.
    ///
    /// # Errors
    ///
    /// This function will return an error if any of the mandatory parameters are missing.
    pub fn build(self) -> Result<ClientConfig, ClientConfigError> {
        let Some(id) = self.id else {
            return Err(ClientConfigError::IdMissing);
        };
        let Some(private_key) = self.private_key else {
            return Err(ClientConfigError::PrivateKeyMissing);
        };
        let Some(replicas) = self.replicas else {
            return Err(ClientConfigError::ReplicasMissing);
        };
        Ok(ClientConfig { id, private_key, replicas: Arc::new(replicas) })
    }
}

impl Error for ClientConfigError {}
impl Display for ClientConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientConfigError::IdMissing => write!(f, "ID not set"),
            ClientConfigError::PrivateKeyMissing => write!(f, "Private key not set"),
            ClientConfigError::ReplicasMissing => write!(f, "Trusted replicas not set"),
        }
    }
}
