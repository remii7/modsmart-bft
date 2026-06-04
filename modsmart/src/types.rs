use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

pub type ClientId = SocketAddr;
pub type ReplicaId = SocketAddr;

pub type FairnessPredicate =
    dyn FnMut(&Vec<(Request, ClientId)>) -> Vec<(Request, ClientId)> + Send;

pub type ConsensusInstance = u64;
pub type Proof = Vec<u8>;
pub type ProposedValue = Vec<u8>;
pub type Sequence = u64;

pub struct DecisionEvent {
    pub instance: ConsensusInstance,
    pub batch: Vec<(Request, ClientId)>,
    pub proof: Proof,
}

/// Message received from the set of known replicas in response to a command
/// invoked by a [`Client`].
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Reply {
    pub sequence: Sequence,
    pub result: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Clone)]
pub struct Request {
    pub next_sequence: u64,
    pub command: Vec<u8>,
}
