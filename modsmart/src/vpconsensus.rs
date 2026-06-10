use crate::types::{ClientId, ConsensusInstance, ReplicaId, Request};

#[cfg(test)]
use mockall::automock;

#[cfg_attr(test, automock)]
pub trait VPConsensus {
    // TODO Figure out how to pass gamma
    fn propose<'a>(&self, instance: u64, leader: &ReplicaId, batch: &[&'a (Request, ClientId)]);

    fn timeout(&self, instance: u64, leader: &ReplicaId);
}

pub struct Decision {
    pub instance: ConsensusInstance,
    pub value: Vec<(Request, ClientId)>,
    pub proof: Proof,
}

pub type Proof = Vec<u8>;
