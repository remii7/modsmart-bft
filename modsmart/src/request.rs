use std::error::Error;

use network::crypto::signing::Signable;
use serde::{Deserialize, Serialize};
use serde_wrapper::serialize_into_writer;

use crate::{
    common::{NodeId, Sequence},
    state::{Command, CommandResult},
};

/// Request identifier made of client ID and sequence number.
pub type RequestId = (NodeId, Sequence);
/// Reply identifier made of replica ID and sequence number.
pub type ReplyId = (NodeId, Sequence);

/// Message sent by a `Client` to all `Replica`s. Contains a command to be executed by the
/// underlying service.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Request {
    id: RequestId,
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
        Self { id: (client, sequence), command }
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
        self.id.0
    }

    /// Returns this request's sequence number.
    #[must_use]
    pub fn sequence(&self) -> Sequence {
        self.id.1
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
    pub fn id(&self) -> &RequestId {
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
