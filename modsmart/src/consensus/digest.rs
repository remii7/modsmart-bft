use crate::{common::ConsensusInstance, request::RequestId, signing::Signable};
use network::crypto::digest::Digest;
use serde::{Deserialize, Serialize};

/// Hash of a batch of requests. The 256-bit array is the actual hash, while `ConsensusInstance`
/// is the instance number the batch was proposed in.
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct BatchDigest(Digest, ConsensusInstance);

impl BatchDigest {
    /// Calculates a digest from the given request IDs and consensus instance.
    ///
    /// # Errors
    ///
    /// Will return an error if hashing fails.
    pub fn new<'a>(ids: impl Iterator<Item = &'a RequestId>, instance: ConsensusInstance) -> Self {
        let mut maker = Digest::maker().chain_update(&instance.to_be_bytes());
        for id in ids {
            maker.update(id.as_bytes());
        }
        Self(maker.finalize(), instance)
    }
}

impl Signable for BatchDigest {
    fn digest(&self) -> Digest {
        self.0
    }
}
