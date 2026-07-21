use std::{collections::HashMap, net::SocketAddr};

use network::crypto::pk::Signed;

use crate::request::Request;

pub type ClientAddr = SocketAddr;
pub type ReplicaAddr = SocketAddr;
pub type ReplicaId = usize;

pub type ConsensusInstance = u64;
pub type RegencyNumber = usize;

pub(crate) type RequestId = (ClientAddr, Sequence);
pub(crate) type Sequence = u64;

pub(crate) type RequestsById = HashMap<RequestId, Signed<Request>>;
