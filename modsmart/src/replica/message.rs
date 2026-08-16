use std::collections::HashMap;

use network::crypto::signing::Signed;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    common::{NodeId, RegencyNumber},
    replica::{
        logs::{DecisionLog, RequestsById},
        vpconsensus::DecisionProof,
    },
    request::Request,
};

/// Mod-SMaRt message broadcast by a replica on a first timeout.
#[derive(Serialize, Deserialize)]
pub(crate) struct Forwarded(pub(crate) Vec<Signed<Request>>);

/// Mod-SMaRt messages sent among replicas during synchronization.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound = "TProof: DeserializeOwned")]
pub(crate) enum Synchronization<TProof: DecisionProof> {
    Stop(RegencyNumber, RequestsById),
    StopData(RegencyNumber, Signed<DecisionLog<TProof>>),
    Sync(RegencyNumber, HashMap<NodeId, Signed<DecisionLog<TProof>>>),
}

impl<TProof: DecisionProof> From<Synchronization<TProof>>
    for Option<(RegencyNumber, RequestsById)>
{
    fn from(value: Synchronization<TProof>) -> Self {
        let Synchronization::Stop(reg_number, requests) = value else { return None };
        Some((reg_number, requests))
    }
}

impl<TProof: DecisionProof> From<Synchronization<TProof>>
    for Option<(RegencyNumber, Signed<DecisionLog<TProof>>)>
{
    fn from(value: Synchronization<TProof>) -> Self {
        let Synchronization::StopData(reg_number, log) = value else { return None };
        Some((reg_number, log))
    }
}

// TODO Replace the HashMap with a Vec
#[allow(clippy::implicit_hasher)]
impl<TProof: DecisionProof> From<Synchronization<TProof>>
    for Option<(RegencyNumber, HashMap<NodeId, Signed<DecisionLog<TProof>>>)>
{
    fn from(value: Synchronization<TProof>) -> Self {
        let Synchronization::Sync(reg_number, logs) = value else { return None };
        Some((reg_number, logs))
    }
}
