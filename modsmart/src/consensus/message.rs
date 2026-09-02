use std::error::Error;

use crate::{
    common::{ConsensusInstance, NodeId, RegencyNumber},
    consensus::{CommitProof, ConsensusContext, digest::BatchDigest},
    replica::{
        logs::BatchUpdate,
        vpconsensus::{ProtocolMessage, ReplicaContext},
    },
    request::Request,
    signing::Signed,
};
use network::{crypto::signing::Verifier, p2p::peer::PeerSender};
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

    pub(crate) fn is_valid_preprepare<S: PeerSender>(
        &self, from: NodeId, ctx: &mut ReplicaContext<'_, CommitProof>,
        shared: &ConsensusContext<'_, S>,
    ) -> Result<BatchUpdate, Box<dyn Error + Send + Sync>> {
        let ConsensusMessageKind::PrePrepare(batch) = self.kind() else {
            return Err("Not a PrePrepare message".into());
        };
        if self.regency() != ctx.regency.current() || from != ctx.regency.leader_id() {
            return Err("Invalid regency or leader".into());
        }
        ctx.requests.validate_batch(batch, ctx.state, shared.trusted_clients)
    }

    pub(crate) fn is_valid_prepare<S: PeerSender>(
        &self, from: NodeId, current_digest: Option<BatchDigest>,
        ctx: &mut ReplicaContext<'_, CommitProof>, shared: &ConsensusContext<'_, S>,
    ) -> bool {
        let ConsensusMessageKind::Prepare(signed_digest) = self.kind() else {
            return false;
        };
        let Some(key) = shared.trusted_replicas.public_key(from) else {
            return false;
        };
        self.regency() == ctx.regency.current()
            && Some(*signed_digest.data()) == current_digest
            && key.verify(signed_digest.data(), signed_digest.signature()).is_ok()
    }

    pub(crate) fn is_valid_commit<S: PeerSender>(
        &self, from: NodeId, current_digest: Option<BatchDigest>,
        ctx: &mut ReplicaContext<'_, CommitProof>, shared: &ConsensusContext<'_, S>,
    ) -> bool {
        let ConsensusMessageKind::Commit(signed_digest) = self.kind() else {
            return false;
        };
        let Some(key) = shared.trusted_replicas.public_key(from) else {
            return false;
        };
        self.regency() == ctx.regency.current()
            && Some(*signed_digest.data()) == current_digest
            && key.verify(signed_digest.data(), signed_digest.signature()).is_ok()
    }
}
