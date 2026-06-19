use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::types::{ClientId, ConsensusInstance, ReplicaId, Request};

pub type MacKey = Vec<u8>;

#[derive(Serialize, Deserialize, Clone)]
pub struct Decision {
    pub(crate) replica: usize,
    pub(crate) value: Vec<(Request, ClientId)>,
    pub(crate) instance: ConsensusInstance,
    proof: Vec<u8>,
}

impl Decision {
    #[must_use]
    pub(crate) fn new(
        replica: usize, value: Vec<(Request, ClientId)>, instance: ConsensusInstance, key: &[u8],
    ) -> Self {
        let proof = create_mac(instance, &value, key).finalize().into_bytes().to_vec();
        Self { replica, value, instance, proof }
    }

    #[must_use]
    fn verify(&self, key: &[u8]) -> bool {
        let mac = create_mac(self.instance, &self.value, key);
        mac.verify_slice(&self.proof).is_ok()
    }
}

fn create_mac(
    instance: ConsensusInstance, value: &Vec<(Request, ClientId)>, key: &[u8],
) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(&instance.to_le_bytes());
    mac.update(&serde_bare::to_vec(value).unwrap());
    mac
}

type LogType = BTreeMap<ConsensusInstance, Decision>;

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct DecisionLog {
    log: LogType,
}

impl DecisionLog {
    pub(crate) fn new() -> Self {
        Self { log: BTreeMap::default() }
    }

    pub(crate) fn underlying_mut(&mut self) -> &mut LogType {
        &mut self.log
    }

    /// Returns the highest instance of this `DecisionLog`, or `0` if it is empty.
    pub(crate) fn highest_instance(&self) -> ConsensusInstance {
        self.log.last_key_value().map_or(0, |it| *it.0)
    }

    /// Returns `true` if there are no consensus instances missing from this `DecisionLog`,
    /// `false` otherwise.
    pub(crate) fn has_no_gaps(&self) -> bool {
        if self.log.is_empty() {
            return true;
        }
        self.log.keys().zip(self.log.keys().skip(1)).all(|(a, b)| *b == a + 1)
    }

    /// Returns `true` if all `Decision`s in this `DecisionLog` have a valid proof, `false`
    /// otherwise.
    pub(crate) fn all_decisions_are_valid(&self, replicas: &[(ReplicaId, MacKey)]) -> bool {
        if self.log.is_empty() {
            return true;
        }
        for decision in self.log.values() {
            let Some((_, mac_key)) = replicas.get(decision.replica) else {
                log::warn!(
                    "A decision in instance {} carries an invalid replica index ({})",
                    decision.instance,
                    decision.replica
                );
                return false;
            };
            if !decision.verify(mac_key) {
                return false;
            }
        }
        true
    }
}
