use crate::{
    common::{ConsensusInstance, RegencyNumber},
    consensus::digest::BatchDigest,
    replica::vpconsensus::ProtocolMessage,
    request::Request,
    signing::Signed,
};
use serde::{Deserialize, Serialize};

/// Represents a message from the consensus sub-protocol.
///
/// Different types of consensus messages are represented in the `ConsensusMessageKind`
/// type.
#[derive(Serialize, Deserialize, Clone)]
pub struct ConsensusMessage {
    instance: ConsensusInstance,
    regency: RegencyNumber,
    kind: ConsensusMessageKind,
}

/// Represents one of many different consensus stages.
#[derive(Serialize, Deserialize, Clone)]
pub enum ConsensusMessageKind {
    /// Pre-prepare a request, according to the BFT consensus protocol.
    ///
    /// The value `Vec<Signed<Request>>` contains a batch of serialized client requests proposed
    /// by the leader.
    PrePrepare(Vec<Signed<Request>>),
    /// Prepare a batch of requests.
    ///
    /// `Signed<BatchDigest>` is the signed hash of the batch proposed by the leader in its
    /// `PRE-PREPARE` message.
    Prepare(Signed<BatchDigest>),
    /// Commit a batch of requests, signaling the system is ready
    /// to execute them.
    ///
    /// `Signed<BatchDigest>` is the signed hash of the batch proposed by the leader in its
    /// `PRE-PREPARE` message.
    Commit(Signed<BatchDigest>),
}

impl ProtocolMessage for ConsensusMessage {}

impl ConsensusMessage {
    /// Creates a new `ConsensusMessage` with the given instance, regency and message kind.
    #[must_use]
    pub fn new(
        instance: ConsensusInstance, regency: RegencyNumber, kind: ConsensusMessageKind,
    ) -> Self {
        Self { instance, regency, kind }
    }

    /// Returns the instance number this messages was created in.
    pub fn instance(&self) -> ConsensusInstance {
        self.instance
    }

    /// Returns the regency number this message was created in.
    pub fn regency(&self) -> RegencyNumber {
        self.regency
    }

    /// Returns a reference to the consensus message kind.
    #[must_use]
    pub fn kind(&self) -> &ConsensusMessageKind {
        &self.kind
    }
}
