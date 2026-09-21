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
    pub fn new(max_per_batch: usize) -> Self {
        assert!(max_per_batch > 0);
        Self { max_per_batch }
    }
}

impl Fair for Uniform {
    fn select_batch(&mut self, requests: &RequestsById) -> Vec<RequestId> {
        assert!(!requests.is_empty());
        let by_client = requests.keys().copied().into_group_map_by(|id| id.0);
        let max_per_client = (self.max_per_batch / by_client.len()).max(1);
        by_client
            .into_values()
            .flat_map(|v| v.into_iter().take(max_per_client))
            .take(self.max_per_batch)
            .collect()
    }
}
