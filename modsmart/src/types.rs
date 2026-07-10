use std::{collections::HashMap, net::SocketAddr};

use crate::request::Request;

pub type ClientAddr = SocketAddr;
pub type ReplicaAddr = SocketAddr;
pub type ReplicaId = usize;

pub(crate) type RequestId = (ClientAddr, Sequence);
pub(crate) type ConsensusInstance = u64;
pub(crate) type Sequence = u64;

pub(crate) type RequestsById = HashMap<RequestId, Request>;
