use std::{error::Error, fmt::Display, time::Duration};

use network::crypto::pk::Signed;

use crate::{request::Request, types::ReplicaId};

/// Predicate used by replicas to select the next batch of requests when calling VP-Propose.
pub type FairnessPredicate =
    dyn for<'a> FnMut(&Vec<&'a Signed<Request>>) -> Vec<&'a Signed<Request>> + Send;

pub struct ReplicaConfig {
    pub id: ReplicaId,
    pub request_timeout: Duration,
    pub timeout_buffer_size: usize,
    pub fairness_predicate: Box<FairnessPredicate>,
}

#[derive(Default)]
pub struct ReplicaConfigBuilder {
    id: Option<ReplicaId>,
    request_timeout: Duration,
    timeout_buffer_size: usize,
    fairness_predicate: Option<Box<FairnessPredicate>>,
}

#[derive(Debug)]
pub enum ReplicaConfigError {
    IdMissing,
    PredicateMissing,
}

impl ReplicaConfigBuilder {
    /// Creates a new [`ReplicaConfigBuilder`] for constructing [`ReplicaConfig`] objects.
    ///
    /// `id` and `fairness_predicate` must be provided manually.
    /// Default values:
    /// - `request_timeout` (500 ms)
    /// - `timeout_buffer_size` (256)
    #[must_use]
    pub fn new() -> ReplicaConfigBuilder {
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const TIMEOUT_BUFFER_SIZE: usize = 256;

        Self {
            id: None,
            request_timeout: REQUEST_TIMEOUT,
            timeout_buffer_size: TIMEOUT_BUFFER_SIZE,
            fairness_predicate: None,
        }
    }

    #[must_use]
    pub fn id(mut self, id: ReplicaId) -> ReplicaConfigBuilder {
        self.id = Some(id);
        self
    }

    #[must_use]
    pub fn request_timeout(mut self, duration: Duration) -> ReplicaConfigBuilder {
        self.request_timeout = duration;
        self
    }

    #[must_use]
    pub fn timeout_buffer_size(mut self, size: usize) -> ReplicaConfigBuilder {
        self.timeout_buffer_size = size;
        self
    }

    #[must_use]
    pub fn fairness_predicate(mut self, predicate: Box<FairnessPredicate>) -> ReplicaConfigBuilder {
        self.fairness_predicate = Some(predicate);
        self
    }

    /// Consumes this builder and creates a `ReplicaConfig` object.
    ///
    /// # Errors
    ///
    /// This function will return an error if either the id or the fairness predicate are
    /// not supplied manually.
    pub fn build(self) -> Result<ReplicaConfig, ReplicaConfigError> {
        let Some(id) = self.id else {
            return Err(ReplicaConfigError::IdMissing);
        };
        let Some(predicate) = self.fairness_predicate else {
            return Err(ReplicaConfigError::PredicateMissing);
        };
        Ok(ReplicaConfig {
            id,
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
            ReplicaConfigError::PredicateMissing => write!(f, "Fairness predicate not set"),
        }
    }
}
