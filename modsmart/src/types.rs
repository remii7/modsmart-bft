use std::{collections::HashMap, net::SocketAddr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub type ClientId = SocketAddr;
pub type ReplicaId = SocketAddr;

pub type FairnessPredicate =
    dyn for<'a> FnMut(&Vec<&'a (Request, ClientId)>) -> Vec<&'a (Request, ClientId)> + Send;

pub(crate) type RequestId = Uuid;
pub(crate) type ConsensusInstance = u64;
pub(crate) type Sequence = u64;
pub(crate) type RequestsById = HashMap<RequestId, (Request, ClientId)>;

/// Message received from the set of known replicas in response to a command
/// invoked by a [`Client`].
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Reply {
    pub sequence: Sequence,
    pub result: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Clone)]
pub struct Request {
    pub id: RequestId,
    pub sequence: Sequence,
    pub command: Vec<u8>,
}

impl Request {
    #[must_use]
    pub fn new(sequence: Sequence, command: Vec<u8>) -> Self {
        Self { id: Self::generate_id(), sequence, command }
    }

    fn generate_id() -> RequestId {
        Uuid::new_v4()
    }
}
