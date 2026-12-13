use std::error::Error;

use crate::{common::ConsensusInstance, request::RequestId, signing::Signable};
use serde::{Deserialize, Serialize};
use serialization::serialize;
use sha2::{Digest, Sha256};

/// Hash of a batch of requests. The 256-bit array is the actual hash, while `ConsensusInstance`
/// is the instance number the batch was proposed in.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct BatchDigest([u8; 32], ConsensusInstance);

impl BatchDigest {
    /// Calculates a digest from the given request IDs and consensus instance.
    ///
    /// # Errors
    ///
    /// Will return an error if hashing fails.
    pub fn from<'a>(
        ids: impl Iterator<Item = &'a RequestId>, instance: ConsensusInstance,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let mut hasher = Sha256::new();
        hasher.update(serialize(&instance)?);
        for id in ids {
            hasher.update(id);
        }
        Ok(Self(hasher.finalize().into(), instance))
    }
}

impl Signable for BatchDigest {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        serialize(self)
    }
}
