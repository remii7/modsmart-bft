use std::{error::Error, fmt::Display, time::Duration};

use network::crypto::signing::PrivateKey;

use crate::{common::NodeId, replica::logs::RequestsById, request::RequestId};

/// Predicate used by replicas to select the next batch of requests when calling VP-Propose.
pub trait FairnessPredicate: FnMut(&RequestsById) -> Vec<RequestId> + Send {}
impl<F> FairnessPredicate for F where F: FnMut(&RequestsById) -> Vec<RequestId> + Send {}

/// Contains data such as ID, private key and fairness predicate implementation.
pub struct ReplicaConfig {
    pub id: NodeId,
    pub private_key: PrivateKey,
    pub request_timeout: Duration,
    pub timeout_buffer_size: usize,
    pub fairness_predicate: Box<dyn FairnessPredicate>,
}

/// Builder for [`ReplicaConfig`].
#[derive(Default)]
pub struct ReplicaConfigBuilder {
    id: Option<NodeId>,
    private_key: Option<PrivateKey>,
    request_timeout: Duration,
    timeout_buffer_size: usize,
    fairness_predicate: Option<Box<dyn FairnessPredicate>>,
}

#[derive(Debug)]
pub enum ReplicaConfigError {
    IdMissing,
    PrivateKeyMissing,
    PredicateMissing,
}

impl ReplicaConfigBuilder {
    /// Creates a new [`ReplicaConfigBuilder`] for constructing [`ReplicaConfig`] values.
    ///
    /// Id, private key and fairness predicate must be provided manually.
    /// Default values:
    /// - `request_timeout` (500 ms)
    /// - `timeout_buffer_size` (256)
    #[must_use]
    pub fn new() -> ReplicaConfigBuilder {
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const TIMEOUT_BUFFER_SIZE: usize = 256;

        Self {
            id: None,
            private_key: None,
            request_timeout: REQUEST_TIMEOUT,
            timeout_buffer_size: TIMEOUT_BUFFER_SIZE,
            fairness_predicate: None,
        }
    }

    /// Sets the replica ID.
    #[must_use]
    pub fn id(mut self, id: NodeId) -> ReplicaConfigBuilder {
        self.id = Some(id);
        self
    }

    /// Sets the private key.
    #[must_use]
    pub fn private_key(mut self, key: PrivateKey) -> ReplicaConfigBuilder {
        self.private_key = Some(key);
        self
    }

    /// Sets the duration of each request's timer (both first and second).
    #[must_use]
    pub fn request_timeout(mut self, duration: Duration) -> ReplicaConfigBuilder {
        self.request_timeout = duration;
        self
    }

    /// Sets the buffer size for timed-out requests.
    #[must_use]
    pub fn timeout_buffer_size(mut self, size: usize) -> ReplicaConfigBuilder {
        self.timeout_buffer_size = size;
        self
    }

    /// Sets the fairness predicate implementation.
    #[must_use]
    pub fn fairness_predicate(
        mut self, predicate: Box<dyn FairnessPredicate>,
    ) -> ReplicaConfigBuilder {
        self.fairness_predicate = Some(predicate);
        self
    }

    /// Consumes this builder and creates a `ReplicaConfig` object.
    ///
    /// # Errors
    ///
    /// This function will return an error if either the id, private key or fairness predicate are
    /// not supplied manually.
    pub fn build(self) -> Result<ReplicaConfig, ReplicaConfigError> {
        let Some(id) = self.id else {
            return Err(ReplicaConfigError::IdMissing);
        };
        let Some(private_key) = self.private_key else {
            return Err(ReplicaConfigError::PrivateKeyMissing);
        };
        let Some(predicate) = self.fairness_predicate else {
            return Err(ReplicaConfigError::PredicateMissing);
        };
        Ok(ReplicaConfig {
            id,
            private_key,
            request_timeout: self.request_timeout,
            timeout_buffer_size: self.timeout_buffer_size,
            fairness_predicate: predicate,
        })
    }
}

impl Error for ReplicaConfigError {}
impl Display for ReplicaConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReplicaConfigError::IdMissing => write!(f, "Replica ID not set"),
            ReplicaConfigError::PrivateKeyMissing => write!(f, "Private key not set"),
            ReplicaConfigError::PredicateMissing => write!(f, "Fairness predicate not set"),
        }
    }
}
