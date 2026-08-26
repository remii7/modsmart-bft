use std::error::Error;

use network::crypto::signing::{Signable, Signed};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    common::{ConsensusInstance, NodeId},
    replica::{logs::RequestLog, regency::Regency},
    request::RequestId,
    state::State,
};

#[cfg(test)]
use mockall::automock;

pub trait ProtocolMessage: Serialize + DeserializeOwned {}
pub trait DecisionProof: Serialize + DeserializeOwned + Clone + Default {}

pub struct ReplicaContext<'a, P: DecisionProof> {
    pub regency: &'a Regency<P>,
    pub requests: &'a mut RequestLog,
    pub state: &'a dyn State,
}

/// VP-Consensus primitives from the paper.
#[cfg_attr(test, automock(type Protocol=test::MockVPProtocol; type Proof=test::MockProof;))]
// TODO Get rid of automock so I can actually elide all lifetimes
#[allow(clippy::elidable_lifetime_names)]
pub trait VPConsensus {
    type Protocol: ProtocolMessage;
    type Proof: DecisionProof;

    /// VP-Propose
    fn propose<'a>(
        &mut self, instance: ConsensusInstance, batch: Vec<RequestId>,
        ctx: ReplicaContext<'a, Self::Proof>,
    );

    /// VP-Timeout
    fn timeout<'a>(&mut self, instance: ConsensusInstance, ctx: ReplicaContext<'a, Self::Proof>);

    fn handle_message<'a>(
        &mut self, from: NodeId, message: Self::Protocol, ctx: ReplicaContext<'a, Self::Proof>,
    ) -> Vec<(Decision, Self::Proof)>;

    /// Validates the given decision proof.
    ///
    /// # Errors
    ///
    /// Returns an error if the proof is invalid.
    fn verify_proof(
        &self, decision: &Decision, proof: &Self::Proof,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;

    fn is_deciding(&self) -> bool;
}

/// Models a decision made by the VP-Consensus module following a proposal from the leader.
#[derive(Serialize, Deserialize, Clone)]
pub struct Decision {
    value: Vec<RequestId>,
    instance: ConsensusInstance,
}

impl<'a, P: DecisionProof> ReplicaContext<'a, P> {
    pub fn new(
        regency: &'a Regency<P>, requests: &'a mut RequestLog, state: &'a dyn State,
    ) -> Self {
        Self { regency, requests, state }
    }
}

impl Decision {
    /// Creates a new `Decision` with the given instance number and decided values.
    #[must_use]
    pub fn new(value: Vec<RequestId>, instance: ConsensusInstance) -> Self {
        Self { value, instance }
    }

    #[must_use]
    pub fn value(&self) -> &[RequestId] {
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
