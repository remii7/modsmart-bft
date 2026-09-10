use crate::{
    replica::{logs::RequestLog, regency::Regency, vpconsensus::DecisionProof},
    state::State,
};

/// Wrapper for data that represents part of the current state of a replica.
pub struct ReplicaContext<'a, P: DecisionProof> {
    pub regency: &'a Regency<P>,
    pub requests: &'a mut RequestLog,
    pub state: &'a dyn State,
}

impl<'a, P: DecisionProof> ReplicaContext<'a, P> {
    /// Creates a new `ReplicaContext` with the given references.
    pub fn new(
        regency: &'a Regency<P>, requests: &'a mut RequestLog, state: &'a dyn State,
    ) -> Self {
        Self { regency, requests, state }
    }
}
