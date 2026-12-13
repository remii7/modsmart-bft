use std::fmt;

use network::{
    crypto::{
        digest::Digest,
        signing::{PublicKey, Signable},
    },
    trust::NodeId,
};
use serde::{Deserialize, Serialize};

use crate::{
    common::Sequence,
    state::{Command, CommandResult},
};

/// Hash of client ID and sequence number identifying a request.
pub type RequestId = Digest;
/// Reply identifier made of replica ID and sequence number.
pub type ReplyId = (NodeId, Sequence);

/// Message sent by a `Client` to all `Replica`s. Contains a command to be executed by the
/// underlying service.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Request {
    id: RequestId,
    client: PublicKey,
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
    /// Creates a new `Request` with the given client public key and sequence number as the request
    /// ID.
    #[must_use]
    pub fn new(client: PublicKey, sequence: Sequence, command: Command) -> Self {
        let id = Self::make_id(client, sequence, &command);
        Self { id, client, sequence, command }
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

    /// Returns the public key of the client that sent this request.
    #[must_use]
    pub fn client(&self) -> &PublicKey {
        &self.client
    }

    /// Returns this request's sequence number.
    #[must_use]
    pub fn sequence(&self) -> Sequence {
        self.sequence
    }

    #[must_use]
    pub fn validate_id(&self) -> bool {
        self.id == Self::make_id(self.client, self.sequence, &self.command)
    }

    fn make_id(client: PublicKey, sequence: Sequence, command: &Command) -> RequestId {
        Digest::maker()
            .chain_update(client.as_bytes())
            .chain_update(&sequence.to_be_bytes())
            .chain_update(command)
            .finalize()
    }

    /// Creates a mock request with an empty command.
    #[cfg(test)]
    #[must_use]
    pub fn mock(client: PublicKey, sequence: Sequence) -> Self {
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
    fn digest(&self) -> Digest {
        Digest::maker()
            .chain_update(&self.command)
            .chain_update(self.client.as_bytes())
            .chain_update(&self.sequence.to_be_bytes())
            .finalize()
    }
}

impl Signable for Reply {
    fn digest(&self) -> Digest {
        Digest::maker()
            .chain_update(&self.result)
            .chain_update(&self.replica().to_be_bytes())
            .chain_update(&self.sequence().to_be_bytes())
            .finalize()
    }
}

impl fmt::Display for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.id)
    }
}
