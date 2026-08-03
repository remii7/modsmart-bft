use std::error::Error;

#[cfg(test)]
use mockall::automock;
use network::crypto::signing::{Signable, Signed};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    common::{ConsensusInstance, NodeId},
    replica::{logs::RequestLog, regency::Regency},
    request::{Request, RequestId},
    state::State,
};

pub trait ProtocolMessage: Serialize + DeserializeOwned + Signable {}
pub trait DecisionProof: Serialize + DeserializeOwned + Clone + Default {}

/// VP-Consensus primitives from the paper.
#[cfg_attr(test, automock(type Protocol=test::MockVPProtocol; type Proof=test::MockProof;))]
pub trait VPConsensus {
    type Protocol: ProtocolMessage;
    type Proof: DecisionProof;

    /// VP-Propose
    fn propose(
        &mut self, instance: ConsensusInstance, batch: Vec<Signed<Request>>,
        regency: &Regency<Self::Proof>,
    );

    /// VP-Timeout
    fn timeout(&mut self, instance: ConsensusInstance, regency: &Regency<Self::Proof>);

    // TODO Get rid of automock so I can use impl instead of dyn
    fn handle_message(
        &mut self, from: NodeId, message: Signed<Self::Protocol>, regency: &Regency<Self::Proof>,
        requests: &mut RequestLog, state: &dyn State,
    ) -> Option<Vec<(Decision, Self::Proof)>>;

    /// Validates the given decision proof.
    ///
    /// # Errors
    ///
    /// Returns an error if the proof is invalid.
    fn verify_proof(&self, proof: &Self::Proof) -> Result<(), Box<dyn Error>>;
}

/// Models a decision made by the VP-Consensus module following a proposal from the leader.
#[derive(Serialize, Deserialize, Clone)]
pub struct Decision {
    value: Vec<RequestId>,
    instance: ConsensusInstance,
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

// automock forces me to define this stuff here
#[cfg(test)]
pub(crate) mod test {
    use crate::{
        replica::vpconsensus::{DecisionProof, ProtocolMessage},
        request::Request,
    };
    use network::crypto::signing::{Signable, Signed};
    use serde::{Deserialize, Serialize};
    use serde_wrapper::serialize;

    #[derive(Serialize, Deserialize)]
    pub struct MockVPProtocol(pub Vec<Signed<Request>>);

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
