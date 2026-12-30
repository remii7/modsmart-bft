use network::{keyring::Keyring, peer::PeerSender};

use crate::{
    replica::{logs::RequestLog, regency::Regency, vpconsensus::DecisionProof},
    state::State,
};

/// Wrapper for a replica's internal data structures that's constructed from within [`Replica`].
/// It has public visibility because external implementations of [`VPConsensus`] will need to
/// access it.
pub struct ReplicaContext<'a, P: DecisionProof> {
    pub regency: &'a Regency<P>,
    pub requests: &'a mut RequestLog,
    pub state: &'a dyn State,
    pub ring: &'a dyn Keyring,
    pub sender: &'a dyn PeerSender,
}

impl<'a, P: DecisionProof> ReplicaContext<'a, P> {
    /// Creates a new `ReplicaContext` with the given references.
    pub(crate) fn new(
        regency: &'a Regency<P>, requests: &'a mut RequestLog, state: &'a dyn State,
        ring: &'a dyn Keyring, sender: &'a dyn PeerSender,
    ) -> Self {
        Self { regency, requests, state, ring, sender }
    }
}
