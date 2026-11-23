use itertools::Itertools;

use crate::{replica::logs::RequestsById, request::RequestId};

/// Predicate used by replicas to select the next batch of requests when calling VP-Propose.
pub trait Fair: Send + 'static {
    /// Selects a batch from the given set of requests.
    fn select_batch(&mut self, requests: &RequestsById) -> Vec<RequestId>;
}

pub struct Uniform {
    max_per_batch: usize,
}

impl Uniform {
    /// Creates a new [`Uniform`] predicate with the given maximum number of requests per batch.
    ///
    /// # Panics
    ///
    /// Panics if `max_per_batch` is zero.
    #[must_use]
    pub fn new(max_per_batch: usize) -> Self {
        assert!(max_per_batch > 0);
        Self { max_per_batch }
    }
}

impl Fair for Uniform {
    fn select_batch(&mut self, requests: &RequestsById) -> Vec<RequestId> {
        assert!(!requests.is_empty());
        let by_client = requests.iter().into_group_map_by(|(_, req)| req.data().client());
        let max_per_client = (self.max_per_batch / by_client.len()).max(1);
        by_client
            .into_values()
            .flat_map(|v| v.into_iter().take(max_per_client))
            .take(self.max_per_batch)
            .map(|it| *it.0)
            .collect()
    }
}
