use std::error::Error;

use crate::{
    crypto::{PrivateKey, PublicKey, Signature, Verifiable},
    request::Request,
    types::{ConsensusInstance, ReplicaAddr, ReplicaId},
};

use ed25519_dalek::{Signer, Verifier};
#[cfg(test)]
use mockall::automock;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// Models a decision made by the VP-Consensus module following a proposal by a replica.
#[derive(Serialize, Deserialize, Clone)]
pub struct Decision {
    pub(crate) replica: ReplicaId,
    pub(crate) value: Vec<Request>,
    pub(crate) instance: ConsensusInstance,
    proof: Vec<u8>,
}

/// VP-Consensus interface from the paper.
#[cfg_attr(test, automock)]
pub trait VPConsensus {
    /// VP-Propose
    // TODO Figure out how to pass gamma
    fn propose<'a>(
        &self, instance: ConsensusInstance, leader: &ReplicaAddr, batch: Vec<&'a Request>,
    );

    /// VP-Timeout
    fn timeout(&self, instance: ConsensusInstance, leader: &ReplicaAddr);

    /// On VP-Decide
    fn rx_decision(&mut self) -> &mut mpsc::Receiver<Decision>;
}

impl Decision {
    /// Creates a new `Decision` and generates proof with the given private key.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic proof could not be generated.
    pub fn new(
        replica: ReplicaId, value: Vec<Request>, instance: ConsensusInstance, key: &PrivateKey,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let bytes = Self::to_bytes(replica, &value, instance)?;
        let proof = key.sign(&bytes).to_vec();
        Ok(Self { replica, value, instance, proof })
    }

    fn to_bytes(
        replica: ReplicaId, value: &[Request], instance: ConsensusInstance,
    ) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(&replica, &mut bytes)?;
        ciborium::into_writer(value, &mut bytes)?;
        ciborium::into_writer(&instance, &mut bytes)?;
        Ok(bytes)
    }
}

impl Verifiable for Decision {
    fn verify(&self, public_key: &PublicKey) -> Result<(), Box<dyn Error + Send + Sync>> {
        let bytes = Self::to_bytes(self.replica, &self.value, self.instance)?;
        let signature = Signature::from_slice(&self.proof)?;
        Ok(public_key.verify(&bytes, &signature)?)
    }
}
