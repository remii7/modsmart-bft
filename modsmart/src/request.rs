use std::error::Error;

use network::crypto::pk::Signable;
use serde::{Deserialize, Serialize};
use serde_wrapper::serialize_into_writer;

use crate::types::{ClientAddr, RequestId, Sequence};

/// Message sent by a `Client` to all `Replica`s. Contains a command to be executed by the
/// underlying service.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Hash, Clone)]
pub struct Request {
    pub id: RequestId,
    pub command: Vec<u8>,
}

/// Message sent by `Replica`s to a `Client` in response to an earlier [`Request`]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Reply {
    pub sequence: Sequence,
    pub result: Vec<u8>,
}

impl Request {
    /// Creates a new `Request` with the given client address and sequence number as ID.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic proof could not be generated.
    pub fn new(client: ClientAddr, sequence: Sequence, command: Vec<u8>) -> Self {
        Self { id: (client, sequence), command }
    }

    #[must_use]
    pub fn client(&self) -> ClientAddr {
        self.id.0
    }

    #[must_use]
    pub fn sequence(&self) -> Sequence {
        self.id.1
    }
}

impl Signable for Request {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let mut bytes = Vec::new();
        serialize_into_writer(&self.command, &mut bytes)?;
        serialize_into_writer(&self.client(), &mut bytes)?;
        serialize_into_writer(&self.sequence(), &mut bytes)?;
        Ok(bytes)
    }
}
