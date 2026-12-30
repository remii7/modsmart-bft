use std::{error::Error, fmt::Display, sync::Arc, time::Duration};

use network::keyring::Keyring;

use crate::{common::Sequence, replica::fair::Fair};

/// Contains replica configuration data.
pub struct ReplicaConfig<K: Keyring> {
    pub ring: Arc<K>,
    pub request_timeout: Duration,
    pub timeout_buffer_size: usize,
    pub fairness_predicate: Box<dyn Fair>,
    pub max_request_sequence_delta: Sequence,
}

/// Builder for [`ReplicaConfig`].
#[derive(Default)]
pub struct ReplicaConfigBuilder<K: Keyring> {
    ring: Option<Arc<K>>,
    request_timeout: Duration,
    timeout_buffer_size: usize,
    fairness_predicate: Option<Box<dyn Fair>>,
    max_request_sequence_delta: Sequence,
}

#[derive(Debug)]
pub enum ReplicaConfigError {
    KeyringMissing,
    PredicateMissing,
}

impl<K: Keyring> ReplicaConfig<K> {
    /// Creates a new [`ReplicaConfigBuilder`] for constructing [`ReplicaConfig`] values.
    ///
    /// Authenticator and fairness predicate must be provided manually.
    /// Default values:
    /// - `request_timeout` (500 ms)
    /// - `timeout_buffer_size` (256)
    /// - `max_request_sequence_delta` (15)
    #[must_use]
    pub fn builder() -> ReplicaConfigBuilder<K> {
        ReplicaConfigBuilder::new()
    }
}

impl<K: Keyring> ReplicaConfigBuilder<K> {
    /// Creates a new [`ReplicaConfigBuilder`] for constructing [`ReplicaConfig`] values.
    #[must_use]
    pub fn new() -> ReplicaConfigBuilder<K> {
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const TIMEOUT_BUFFER_SIZE: usize = 256;
        const MAX_REQUEST_SEQUENCE_DELTA: Sequence = 15;

        Self {
            ring: None,
            request_timeout: REQUEST_TIMEOUT,
            timeout_buffer_size: TIMEOUT_BUFFER_SIZE,
            fairness_predicate: None,
            max_request_sequence_delta: MAX_REQUEST_SEQUENCE_DELTA,
        }
    }

    /// Sets the [`Keyring`] instance containing a replica's private key and the sets of trusted
    /// clients and replicas.
    #[must_use]
    pub fn keyring(mut self, ring: Arc<K>) -> Self {
        self.ring = Some(ring);
        self
    }

    /// Sets the duration of each request's timer (both first and second).
    #[must_use]
    pub fn request_timeout(mut self, duration: Duration) -> Self {
        self.request_timeout = duration;
        self
    }

    /// Sets the buffer size for timed-out requests.
    ///
    /// # Panics
    ///
    /// Will panic if the given value is 0.
    #[must_use]
    pub fn timeout_buffer_size(mut self, size: usize) -> Self {
        assert!(size > 0);
        self.timeout_buffer_size = size;
        self
    }

    /// Requests with a seq number `> lastSeq(c) + 1 + delta` will not be buffered.
    #[must_use]
    pub fn max_request_sequence_delta(mut self, delta: Sequence) -> Self {
        self.max_request_sequence_delta = delta;
        self
    }

    /// Sets the [`Fair`] (fair(V)) implementation.
    #[must_use]
    pub fn fairness_predicate(mut self, predicate: Box<dyn Fair>) -> Self {
        self.fairness_predicate = Some(predicate);
        self
    }

    /// Consumes this builder and creates a `ReplicaConfig` object.
    ///
    /// # Errors
    ///
    /// This function will return an error if any of the mandatory parameters are missing.
    pub fn build(self) -> Result<ReplicaConfig<K>, ReplicaConfigError> {
        let Some(ring) = self.ring else {
            return Err(ReplicaConfigError::KeyringMissing);
        };
        let Some(predicate) = self.fairness_predicate else {
            return Err(ReplicaConfigError::PredicateMissing);
        };
        Ok(ReplicaConfig {
            ring,
            request_timeout: self.request_timeout,
            timeout_buffer_size: self.timeout_buffer_size,
            fairness_predicate: predicate,
            max_request_sequence_delta: self.max_request_sequence_delta,
        })
    }
}

impl Error for ReplicaConfigError {}
impl Display for ReplicaConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReplicaConfigError::KeyringMissing => write!(f, "Keyring not set"),
            ReplicaConfigError::PredicateMissing => write!(f, "Fairness predicate not set"),
        }
    }
}
