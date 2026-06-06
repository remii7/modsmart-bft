use std::net::SocketAddr;

use crate::types::{ClientId, ConsensusInstance, Proof, ReplicaId, Request};

#[cfg(test)]
use mockall::automock;

#[cfg_attr(test, automock)]
pub trait VPConsensus {
    // TODO Figure out how to pass gamma
    fn propose(&self, instance: u64, leader: ReplicaId, batch: &[(Request, ClientId)]);

    fn timeout(&self, instance: u64, leader: SocketAddr);
}

pub struct Decision {
    pub instance: ConsensusInstance,
    pub value: Vec<(Request, ClientId)>,
    pub proof: Proof,
}
