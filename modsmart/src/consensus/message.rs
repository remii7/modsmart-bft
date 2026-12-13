use std::error::Error;

use crate::{
    common::{ConsensusInstance, RegencyNumber},
    consensus::{CommitProof, digest::BatchDigest},
    replica::{context::ReplicaContext, logs::BatchUpdate, vpconsensus::ProtocolMessage},
    request::Request,
    signing::Signed,
};
use network::{
    crypto::{digest::Digest, signing::Signable},
    trust::NodeId,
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

    pub(crate) fn is_valid_preprepare(
        &self, from: NodeId, ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> Result<BatchUpdate, Box<dyn Error + Send + Sync>> {
        let ConsensusMessageKind::PrePrepare(batch) = self.kind() else {
            return Err("Not a PrePrepare message".into());
        };
        if self.regency() != ctx.regency.current() || from != ctx.regency.leader_id() {
            return Err("Invalid regency or leader".into());
        }
        ctx.requests.validate_proposed_batch(batch.iter(), ctx.state, &ctx.config.clients)
    }

    pub(crate) fn is_valid_prepare(
        &self, from: NodeId, current_digest: Option<BatchDigest>,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> bool {
        let ConsensusMessageKind::Prepare(signed_digest) = self.kind() else {
            return false;
        };
        let Some(key) = ctx.config.replicas.public_key_by_id(from) else {
            return false;
        };
        self.regency() == ctx.regency.current()
            && Some(*signed_digest.data()) == current_digest
            && key.verify(signed_digest.data(), signed_digest.signature()).is_ok()
    }

    pub(crate) fn is_valid_commit(
        &self, from: NodeId, current_digest: Option<BatchDigest>,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> bool {
        let ConsensusMessageKind::Commit(signed_digest) = self.kind() else {
            return false;
        };
        let Some(key) = ctx.config.replicas.public_key_by_id(from) else {
            return false;
        };
        self.regency() == ctx.regency.current()
            && Some(*signed_digest.data()) == current_digest
            && key.verify(signed_digest.data(), signed_digest.signature()).is_ok()
    }
}

impl Signable for ConsensusMessage {
    fn digest(&self) -> Digest {
        let tag: u8 = match &self.kind {
            ConsensusMessageKind::PrePrepare(_) => 0,
            ConsensusMessageKind::Prepare(_) => 1,
            ConsensusMessageKind::Commit(_) => 2,
        };

        let mut maker = Digest::maker()
            .chain_update(&self.instance.to_be_bytes())
            .chain_update(&self.regency.to_be_bytes())
            .chain_update(&[tag]);

        match &self.kind {
            ConsensusMessageKind::PrePrepare(batch) => {
                for signed_request in batch {
                    maker.update(signed_request.digest().as_bytes());
                }
            }
            ConsensusMessageKind::Prepare(signed_digest)
            | ConsensusMessageKind::Commit(signed_digest) => {
                maker.update(signed_digest.digest().as_bytes());
            }
        }

        maker.finalize()
    }
}
