use std::error::Error;

use network::{
    crypto::signing::{Signable, Signed},
    trust::{NodeId, Trusted},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    common::ConsensusInstance,
    replica::context::ReplicaContext,
    request::{Request, RequestId},
};

#[cfg(test)]
use mockall::automock;

/// Consensus protocol message.
pub trait ProtocolMessage: Serialize + DeserializeOwned {}
/// Cryptographic proof associated with a [`Decision`] made by the consensus protocol.
pub trait DecisionProof: Serialize + DeserializeOwned + Clone + Default {}

/// VP-Consensus primitives from the paper.
#[cfg_attr(test, automock(type Protocol=test::MockVPProtocol; type Proof=test::MockProof;))]
// TODO Get rid of automock so I can actually elide all lifetimes
#[allow(clippy::elidable_lifetime_names)]
pub trait VPConsensus {
    type Protocol: ProtocolMessage;
    type Proof: DecisionProof;

    /// Proposes a batch of requests for the given instance. Only the current leader should
    /// broadcast the proposal to the replica set.
    fn propose<'a>(
        &mut self, instance: ConsensusInstance, batch: Vec<RequestId>,
        ctx: ReplicaContext<'a, Self::Proof>,
    );

    /// Signals that synchronization has concluded and that the given consensus instance can resume.
    fn timeout<'a>(&mut self, instance: ConsensusInstance, ctx: ReplicaContext<'a, Self::Proof>);

    /// Marks the consensus instance of the given decision as completed. Called by the replica after
    /// processing a decision.
    fn finalize_instance_of(&mut self, decision: &Decision);

    /// Handles a message that's part of the specific consensus protocol implementing `VPConsensus`.
    /// Returns a decision alongside its cryptographic proof if the current consensus instance has
    /// concluded, `None` otherwise.
    fn handle_message<'a>(
        &mut self, from: NodeId, message: Self::Protocol, ctx: ReplicaContext<'a, Self::Proof>,
    ) -> Option<(Decision, Self::Proof)>;

    /// Validates the given decision proof.
    ///
    /// # Errors
    ///
    /// Returns an error if the proof is invalid.
    fn verify_proof(
        &self, decision: &Decision, proof: &Self::Proof, replicas: &Trusted,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;

    /// Returns `true` if a consensus instance is running and has not yet produced a decision,
    /// `false` otherwise.
    fn is_deciding(&self) -> bool;
}

/// Models a decision made by the VP-Consensus module following a proposal from the leader.
#[derive(Serialize, Deserialize, Clone)]
pub struct Decision {
    value: Vec<Signed<Request>>,
    instance: ConsensusInstance,
}

impl Decision {
    /// Creates a new `Decision` with the given instance number and decided values. Values are
    /// automatically sorted by sequence number.
    #[must_use]
    pub fn new(value: Vec<Signed<Request>>, instance: ConsensusInstance) -> Self {
        Self { value, instance }
    }

    #[must_use]
    pub fn value(&self) -> &[Signed<Request>] {
        &self.value
    }

    #[must_use]
    pub fn instance(&self) -> &ConsensusInstance {
        &self.instance
    }
}

impl<T: Signable + Serialize + DeserializeOwned> ProtocolMessage for Signed<T> {}

// automock forces me to define this stuff here
#[cfg(test)]
pub(crate) mod test {
    use crate::{
        replica::vpconsensus::{DecisionProof, ProtocolMessage},
        request::RequestId,
    };
    use network::crypto::signing::Signable;
    use serde::{Deserialize, Serialize};
    use serde_wrapper::serialize;

    #[derive(Serialize, Deserialize)]
    pub struct MockVPProtocol(pub Vec<RequestId>);

    #[derive(Clone, Serialize, Deserialize, Default)]
    pub enum MockProof {
        #[default]
        Valid,
        Invalid,
    }

    impl ProtocolMessage for MockVPProtocol {}
    impl Signable for MockVPProtocol {
        fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
            serialize(&self)
        }
    }

    impl DecisionProof for MockProof {}
}
