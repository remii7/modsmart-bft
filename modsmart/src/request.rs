use std::error::Error;

use ed25519_dalek::{Signer, Verifier};
use serde::{Deserialize, Serialize};

use crate::{
    crypto::{PrivateKey, PublicKey, Signature, Verifiable},
    types::{ClientAddr, RequestId, Sequence},
};

/// Message sent by a `Client` to all `Replica`s. Contains a command to be executed by the
/// underlying service.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Clone)]
pub struct Request {
    pub id: RequestId,
    pub command: Vec<u8>,
    proof: Vec<u8>,
}

/// Message sent by `Replica`s to a `Client` in response to an earlier [`Request`]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Reply {
    pub sequence: Sequence,
    pub result: Vec<u8>,
}

impl Request {
    /// Creates a new `Request` with the given client address and sequence number as ID.
    /// Also signs the request with the given private key.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic proof could not be generated.
    pub fn new(
        client: ClientAddr, sequence: Sequence, command: Vec<u8>, key: &PrivateKey,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let bytes = Self::to_bytes(client, sequence, &command)?;
        let proof = key.sign(&bytes).to_vec();
        Ok(Self { id: (client, sequence), command, proof })
    }

    #[must_use]
    pub fn client(&self) -> ClientAddr {
        self.id.0
    }

    #[must_use]
    pub fn sequence(&self) -> Sequence {
        self.id.1
    }

    fn to_bytes(
        client: ClientAddr, sequence: Sequence, command: &[u8],
    ) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(command, &mut bytes)?;
        ciborium::into_writer(&client, &mut bytes)?;
        ciborium::into_writer(&sequence, &mut bytes)?;
        Ok(bytes)
    }
}

impl Verifiable for Request {
    fn verify(&self, public_key: &PublicKey) -> Result<(), Box<dyn Error + Send + Sync>> {
        let bytes = Self::to_bytes(self.id.0, self.id.1, &self.command)?;
        let signature = Signature::from_slice(&self.proof)?;
        Ok(public_key.verify(&bytes, &signature)?)
    }
}
