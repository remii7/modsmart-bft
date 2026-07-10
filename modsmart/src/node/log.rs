use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    crypto::{PublicKey, Verifiable},
    types::{ConsensusInstance, ReplicaId},
    vpconsensus::Decision,
};

type LogType = BTreeMap<ConsensusInstance, Decision>;

/// Container for [`Decision`] objects.
#[derive(Default, Serialize, Deserialize, Clone)]
pub(crate) struct DecisionLog {
    log: LogType,
}

impl DecisionLog {
    pub(crate) fn new() -> Self {
        Self { log: BTreeMap::default() }
    }

    pub(crate) fn insert(&mut self, decision: Decision) -> Option<Decision> {
        self.log.insert(decision.instance, decision)
    }

    /// Consumes this `DecisionLog` and gives ownership of the underlying log to the caller.
    pub(crate) fn into(self) -> LogType {
        self.log
    }

    pub(crate) fn len(&self) -> usize {
        self.log.len()
    }

    /// Returns the highest consensus instance of this `DecisionLog`, or `0` if it is empty.
    pub(crate) fn highest_instance(&self) -> ConsensusInstance {
        self.log.last_key_value().map_or(0, |it| *it.0)
    }

    /// Returns `true` if there are no consensus instances missing from this `DecisionLog`, `false`
    /// otherwise.
    pub(crate) fn has_no_gaps(&self) -> bool {
        self.log.keys().zip(self.log.keys().skip(1)).all(|(a, b)| *b == a + 1)
    }

    /// Verifies that all `Decision`s in this log have valid proofs against the public key of the
    /// replicas that signed them.
    /// Returns `true` if all proofs are valid, `false` otherwise.
    pub(crate) fn all_valid<'a, F>(&self, get_key: F) -> bool
    where
        F: Fn(ReplicaId) -> Option<&'a PublicKey>,
    {
        self.log
            .iter()
            .map(|e| (e.1, get_key(e.1.replica)))
            .all(|(d, k)| k.is_some() && d.verify(k.unwrap()).is_ok())
    }
}
