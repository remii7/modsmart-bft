use std::{error::Error, fmt};

use network::crypto::signing::Signable;
use serde::{Deserialize, Serialize};
use serde_wrapper::serialize_into_writer;
use sha2::{Digest, Sha256};

use crate::{
    common::{NodeId, Sequence},
    state::{Command, CommandResult},
};

/// Hash of client ID and sequence number identifying a request.
pub type RequestId = [u8; 32];
/// Reply identifier made of replica ID and sequence number.
pub type ReplyId = (NodeId, Sequence);

/// Message sent by a `Client` to all `Replica`s. Contains a command to be executed by the
/// underlying service.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Request {
    id: RequestId,
    client: NodeId,
    sequence: Sequence,
    command: Command,
}

/// Message sent by `Replica`s to a `Client` in response to an earlier [`Request`]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Reply {
    id: ReplyId,
    result: CommandResult,
}

impl Request {
    /// Creates a new `Request` with the given client ID and sequence number as the request ID.
    #[must_use]
    pub fn new(client: NodeId, sequence: Sequence, command: Command) -> Self {
        Self { id: Self::make_id(client, sequence, &command), client, sequence, command }
    }

    /// Returns this request's ID.
    #[must_use]
    pub fn id(&self) -> &RequestId {
        &self.id
    }

    /// Returns this request's command.
    #[must_use]
    pub fn command(&self) -> &Command {
        &self.command
    }

    /// Returns the ID of the client that sent this request.
    #[must_use]
    pub fn client(&self) -> NodeId {
        self.client
    }

    /// Returns this request's sequence number.
    #[must_use]
    pub fn sequence(&self) -> Sequence {
        self.sequence
    }

    #[must_use]
    pub fn validate_id(&self) -> bool {
        let recomputed_id = Self::make_id(self.client, self.sequence, &self.command);
        recomputed_id == self.id
    }

    fn make_id(client: NodeId, sequence: Sequence, command: &Command) -> RequestId {
        let mut hasher = Sha256::new();
        hasher.update(client.to_be_bytes());
        hasher.update(sequence.to_be_bytes());
        hasher.update(command);
        hasher.finalize().into()
    }

    /// Creates a mock request with an empty command.
    #[cfg(test)]
    pub fn mock(client: NodeId, sequence: Sequence) -> Self {
        Self::new(client, sequence, vec![])
    }
}

impl Reply {
    /// Creates a new `Reply` with the given replica ID, sequence number and result.
    #[must_use]
    pub fn new(replica: NodeId, sequence: Sequence, result: CommandResult) -> Self {
        Self { id: (replica, sequence), result }
    }

    /// Returns this reply's ID.
    #[must_use]
    pub fn id(&self) -> &ReplyId {
        &self.id
    }

    /// Returns the ID of the replica that sent this reply.
    #[must_use]
    pub fn replica(&self) -> NodeId {
        self.id.0
    }

    /// Returns this reply's sequence number.
    #[must_use]
    pub fn sequence(&self) -> Sequence {
        self.id.1
    }

    /// Consumes this reply and returns its result.
    #[must_use]
    pub fn into_result(self) -> CommandResult {
        self.result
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

impl Signable for Reply {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let mut bytes = Vec::new();
        serialize_into_writer(&self.result, &mut bytes)?;
        serialize_into_writer(&self.replica(), &mut bytes)?;
        serialize_into_writer(&self.sequence(), &mut bytes)?;
        Ok(bytes)
    }
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "(client {}, seq {})", self.client, self.sequence)
    }
}
