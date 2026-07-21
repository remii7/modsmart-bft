use std::error::Error;

use network::crypto::pk::{Signable, Signed};
use serde::{Deserialize, Serialize};
use serde_wrapper::serialize_into_writer;
use tokio::sync::mpsc;

use crate::{
    request::Request,
    types::{ConsensusInstance, RegencyNumber, ReplicaId},
};

#[cfg(test)]
use mockall::automock;

/// VP-Consensus primitives from the paper. `VP-Decide` is modelled separately as type `Decision`.
#[cfg_attr(test, automock)]
pub trait VPConsensus {
    /// VP-Propose
    // TODO Figure out how to pass gamma
    fn propose<'a>(
        &mut self, instance: ConsensusInstance, leader: ReplicaId, batch: Vec<&'a Signed<Request>>,
    );

    /// VP-Timeout
    fn timeout(&mut self, instance: ConsensusInstance, leader: ReplicaId, regency: RegencyNumber);

    /// VP-Decide
    fn on_decision(&mut self) -> &mut mpsc::Receiver<Signed<Decision>>;
}

/// Models a decision made by the VP-Consensus module following a proposal from the leader.
#[derive(Serialize, Deserialize, Clone)]
pub struct Decision {
    replica: ReplicaId,
    value: Vec<Signed<Request>>,
    instance: ConsensusInstance,
}

impl Decision {
    /// Creates a new `Decision` with the given replica ID, instance number and decided values.
    pub fn new(
        replica: ReplicaId, value: Vec<Signed<Request>>, instance: ConsensusInstance,
    ) -> Self {
        Self { replica, value, instance }
    }

    pub fn replica(&self) -> &ReplicaId {
        &self.replica
    }

    pub fn value(&self) -> &[Signed<Request>] {
        &self.value
    }

    pub fn instance(&self) -> &ConsensusInstance {
        &self.instance
    }
}

impl Signable for Decision {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let mut bytes = Vec::new();
        serialize_into_writer(&self.replica, &mut bytes)?;
        serialize_into_writer(&self.value, &mut bytes)?;
        serialize_into_writer(&self.instance, &mut bytes)?;
        Ok(bytes)
    }
}
