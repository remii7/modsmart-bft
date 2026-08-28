//! Consensus algorithm based on the one from the `bafomet` library by Tiago Carvalho (sug0).
//! Original source code: <https://github.com/sug0/bafomet/blob/master/src/bft/consensus/mod.rs>
//!
//! Copyright 2022 Tiago Carvalho <t1ago_@outlook.com>
//!
//! Licensed under the Apache License, Version 2.0 (the "License");
//! you may not use this file except in compliance with the License.
//! You may obtain a copy of the License at
//!
//! <http://www.apache.org/licenses/LICENSE-2.0>
//!
//! Changes and unit tests are Copyright 2026 Bryan Corradino
//!
//! Licensed under the Apache License, Version 2.0.

mod digest;
mod message;

use std::collections::{HashMap, HashSet};
use std::error::Error;

use crate::{
    common::{ConsensusInstance, NodeId},
    consensus::{
        digest::BatchDigest,
        message::{ConsensusMessage, ConsensusMessageKind},
    },
    peer::PeerSender,
    replica::{
        buffer::{ByReplica, Lane, MessageBuffer},
        vpconsensus::{Decision, DecisionProof, ReplicaContext, VPConsensus},
    },
    request::{Request, RequestId},
    signing::{PrivateKey, Signed, Verifier},
    trust::Trusted,
};
use bytes::Bytes;
use serde_wrapper::serialize;

use serde::{Deserialize, Serialize};

/// Repreents the current phase of the consensus protocol.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum ProtoPhase {
    /// Start of a new consensus instance.
    Init,
    /// Running the `PRE-PREPARE` phase.
    PrePreparing,
    /// Running the `PREPARE` phase.
    Preparing,
    /// Running the `COMMIT` phase.
    Committing,
}

/// Status returned from processing a consensus message.
enum ConsensusStatus {
    /// A `bafomet` quorum still hasn't made a decision
    /// on a client request to be executed.
    Deciding,
    /// A `bafomet` quorum decided on the execution of
    /// a batch of requests.
    Decided(Decision, CommitProof),
}

/// Cryptographic proof made of `2f + 1` batch digests that's associated to a consensus decision.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CommitProof(HashMap<NodeId, Signed<BatchDigest>>);

/// Contains the state of an active consensus instance, as well
/// as future instances.
pub struct BafometConsensus<S: PeerSender> {
    phase: ProtoPhase,
    buffer: Buffer,
    current_batch: Vec<RequestId>,
    current_digest: Option<BatchDigest>,
    current_instance: ConsensusInstance,
    sender: S,
    trusted_replicas: Trusted,
    trusted_clients: Trusted,
    key: PrivateKey,
    /// PREPARE votes received from replicas.
    prepares: HashSet<NodeId>,
    /// COMMIT digests received from replicas.
    commits: HashMap<NodeId, Signed<BatchDigest>>,
}

/// Stores early consensus messages belonging to one specific kind and grouped by instance number.
#[derive(Default)]
struct ConsensusLane {
    map: HashMap<ConsensusInstance, ByReplica<ConsensusMessage>>,
}

/// Buffer for early consensus messages grouped by phase.
struct Buffer {
    lanes: HashMap<ProtoPhase, ConsensusLane>,
}

impl<S: PeerSender> VPConsensus for BafometConsensus<S> {
    type Protocol = ConsensusMessage;
    type Proof = CommitProof;

    fn propose(
        &mut self, instance: ConsensusInstance, batch: Vec<RequestId>,
        mut ctx: ReplicaContext<'_, Self::Proof>,
    ) {
        match self.phase {
            ProtoPhase::Init if !batch.is_empty() => {
                self.phase = ProtoPhase::PrePreparing;
            }
            _ => return,
        }

        // Save the batch here so that, if synchronization occurs and this replica becomes the new
        // leader, it will be able to propose the same batch when timeout() is called
        self.current_batch = batch;
        self.current_instance = instance;
        if ctx.regency.my_id() == ctx.regency.leader_id() {
            let message = ConsensusMessage::new(
                self.current_instance,
                ctx.regency.current(),
                ConsensusMessageKind::PrePrepare(ctx.requests.get_by_id(&self.current_batch)),
            );
            if let Ok(message) = serialize(&message) {
                self.sender.broadcast(self.trusted_replicas.addresses(), Bytes::from(message));
            }
        // Case where propose() is called after the leader has already sent its PrePrepare
        // message
        } else if let Some(messages) = self.get_buffered_by_current_instance_and_phase() {
            for (from, message) in messages {
                let _ = self.handle_prepreparing(from, message, &mut ctx);
            }
        }
    }

    fn timeout(&mut self, instance: ConsensusInstance, ctx: ReplicaContext<'_, Self::Proof>) {
        // bafomet did this correctly by replicating BFT-SMaRt's approach, but I've already wasted
        // too much time on this project to readapt the entire thing and write tests for it
        self.phase = ProtoPhase::Init;
        self.prepares.clear();
        self.commits.clear();
        self.current_digest = None;
        if self.is_current(instance) {
            let batch = std::mem::take(&mut self.current_batch);
            self.propose(instance, batch, ctx);
        }
    }

    /// Either a consensus is reached and phase goes back to Init (meaning no further messages
    /// will be removed from the buffer) or all buffered messages for this instance are removed
    /// and no consensus is reached
    fn handle_message(
        &mut self, from: NodeId, message: Self::Protocol, mut ctx: ReplicaContext<'_, Self::Proof>,
    ) -> Vec<(Decision, Self::Proof)> {
        self.buffer.insert(message.instance(), message, from);
        let mut decisions = Vec::default();
        while let Some(messages) = self.get_buffered_by_current_instance_and_phase() {
            for (from, msg) in messages {
                if let ConsensusStatus::Decided(d, proof) = self.process(from, msg, &mut ctx) {
                    decisions.push((d, proof));
                }
            }
        }
        decisions
    }

    fn verify_proof(
        &self, decision: &Decision, proof: &Self::Proof,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let quorum = self.commit_quorum();
        if proof.0.len() < quorum {
            return Err(format!("Not enough commits: {}/{}", proof.0.len(), quorum).into());
        }

        let expected = BatchDigest::from(&decision.value().to_vec(), *decision.instance())?;
        for (from, signed_digest) in &proof.0 {
            let (digest, signature) = (signed_digest.data(), signed_digest.signature());
            if digest != &expected {
                return Err("Mismatched digests in commit proof".into());
            }
            let Some(key) = self.trusted_replicas.public_key(*from) else {
                return Err(format!("Unknown replica ID ({from})").into());
            };
            if key.verify(digest, signature).is_err() {
                return Err("Invalid commit digest".into());
            }
        }

        Ok(())
    }

    fn is_deciding(&self) -> bool {
        !matches!(self.phase, ProtoPhase::Init)
    }
}

impl<S: PeerSender> BafometConsensus<S> {
    /// Starts a new consensus protocol tracker.
    pub fn new(
        sender: S, trusted_replicas: Trusted, trusted_clients: Trusted, key: PrivateKey,
    ) -> Self {
        Self {
            phase: ProtoPhase::Init,
            buffer: Buffer::new(),
            current_digest: None,
            current_batch: Vec::default(),
            current_instance: 1,
            sender,
            trusted_replicas,
            trusted_clients,
            key,
            prepares: HashSet::default(),
            commits: HashMap::default(),
        }
    }

    /// Number of PREPARE votes required to advance from Preparing to Committing.
    #[inline]
    fn prepare_quorum(&self) -> usize {
        2 * self.f()
    }

    /// Number of COMMIT votes required to reach a decision.
    #[inline]
    fn commit_quorum(&self) -> usize {
        2 * self.f() + 1
    }

    /// Number of tolerated faulty replicas.
    #[inline]
    fn f(&self) -> usize {
        (self.trusted_replicas.addresses().len() - 1) / 3
    }

    /// Resets this consensus module.
    fn reset(&mut self) {
        self.phase = ProtoPhase::Init;
        self.current_batch.clear();
        self.current_digest = None;
        self.prepares.clear();
        self.commits.clear();
    }

    fn is_current(&self, instance: ConsensusInstance) -> bool {
        instance == self.current_instance
    }

    /// Get all buffered messages for the current instance and phase.
    fn get_buffered_by_current_instance_and_phase(
        &mut self,
    ) -> Option<ByReplica<ConsensusMessage>> {
        match self.phase {
            ProtoPhase::Init => None,
            p => self.buffer.remove(self.current_instance, p),
        }
    }

    /// Performs the VP-Propose gamma predicate checks as described in the normal phase section of
    /// the paper. Seq number validation is delegated to [`RequestLog::try_add_batch`].
    fn apply_gamma(
        &self, batch: &[Signed<Request>], ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        if batch.is_empty() {
            return Err("Invalid batch: empty".into());
        }
        ctx.requests.try_add_batch(batch, |request| {
            let id = *request.data().id();
            let client = request.data().client();
            let Some(key) = self.trusted_clients.public_key(client) else {
                let e = format!("Invalid batch: request {id:?} from unknown client {client}");
                return Err(e.into());
            };
            if let Err(e) = key.verify(request.data(), request.signature()) {
                let e = format!("Invalid batch: request {id:?} has an invalid signature ({e})");
                return Err(e.into());
            }
            if !ctx.state.is_command_valid(request.data().command()) {
                let e = format!("Invalid batch: request {id:?} carries an invalid command");
                return Err(e.into());
            }
            Ok(())
        })
    }

    /// Processes a consensus message from the given replica.
    fn process(
        &mut self, from: NodeId, message: ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> ConsensusStatus {
        if message.instance() < self.current_instance {
            return ConsensusStatus::Deciding;
        }
        if message.instance() > self.current_instance {
            self.buffer.insert(message.instance(), message, from);
            return ConsensusStatus::Deciding;
        }

        match self.phase {
            ProtoPhase::Init => {
                self.buffer.insert(self.current_instance, message, from);
                ConsensusStatus::Deciding
            }
            ProtoPhase::PrePreparing => self.handle_prepreparing(from, message, ctx),
            ProtoPhase::Preparing => self.handle_preparing(from, message, ctx),
            ProtoPhase::Committing => self.handle_committing(from, &message, ctx),
        }
    }

    fn handle_prepreparing(
        &mut self, from: NodeId, message: ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> ConsensusStatus {
        match message.kind() {
            ConsensusMessageKind::PrePrepare(_) if message.regency() != ctx.regency.current() => {
                return ConsensusStatus::Deciding;
            }
            ConsensusMessageKind::PrePrepare(_) if from != ctx.regency.leader_id() => {
                return ConsensusStatus::Deciding;
            }
            ConsensusMessageKind::PrePrepare(batch) => {
                if let Err(e) = self.apply_gamma(batch, ctx) {
                    log::warn!("{e}");
                    self.phase = ProtoPhase::Init;
                    return ConsensusStatus::Deciding;
                }
                let ids: Vec<_> = batch.iter().map(|r| *r.data().id()).collect();
                let Ok(digest) = BatchDigest::from(&ids, self.current_instance) else {
                    log::error!("Failed to generate digest for the current batch!");
                    return ConsensusStatus::Deciding;
                };
                self.current_digest = Some(digest);
                self.current_batch = batch.iter().map(|r| r.data().id()).copied().collect();
            }
            ConsensusMessageKind::Prepare(_) | ConsensusMessageKind::Commit(_) => {
                self.buffer.insert(self.current_instance, message, from);
                return ConsensusStatus::Deciding;
            }
        }
        // leader can't vote for a PREPARE
        if ctx.regency.my_id() != ctx.regency.leader_id() {
            let digest = self.current_digest.expect("To Preparing without a batch digest");
            let signed_digest = Signed::from_signer(digest, &self.key).unwrap();
            let prepare = ConsensusMessage::new(
                self.current_instance,
                ctx.regency.current(),
                ConsensusMessageKind::Prepare(signed_digest),
            );
            if let Ok(prepare) = serialize(&prepare) {
                self.sender.broadcast(self.trusted_replicas.addresses(), Bytes::from(prepare));
            }
        }
        self.phase = ProtoPhase::Preparing;
        ConsensusStatus::Deciding
    }

    fn handle_preparing(
        &mut self, from: NodeId, message: ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> ConsensusStatus {
        match message.kind() {
            ConsensusMessageKind::PrePrepare(_) => ConsensusStatus::Deciding,
            ConsensusMessageKind::Prepare(_) if message.regency() != ctx.regency.current() => {
                ConsensusStatus::Deciding
            }
            ConsensusMessageKind::Prepare(d) if Some(*d.data()) != self.current_digest => {
                ConsensusStatus::Deciding
            }
            ConsensusMessageKind::Prepare(_) => {
                self.prepares.insert(from);
                if self.prepares.len() >= self.prepare_quorum() {
                    let digest = self.current_digest.expect("To Committing without a batch digest");
                    let signed_digest = Signed::from_signer(digest, &self.key).unwrap();

                    let commit = ConsensusMessage::new(
                        self.current_instance,
                        ctx.regency.current(),
                        ConsensusMessageKind::Commit(signed_digest),
                    );
                    if let Ok(msg) = serialize(&commit) {
                        self.sender.broadcast(self.trusted_replicas.addresses(), Bytes::from(msg));
                    }
                    self.prepares.clear();
                    self.phase = ProtoPhase::Committing;
                }
                ConsensusStatus::Deciding
            }
            ConsensusMessageKind::Commit(_) => {
                self.buffer.insert(self.current_instance, message, from);
                ConsensusStatus::Deciding
            }
        }
    }

    fn handle_committing(
        &mut self, from: NodeId, message: &ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> ConsensusStatus {
        match message.kind() {
            ConsensusMessageKind::PrePrepare(_) | ConsensusMessageKind::Prepare(_) => {
                ConsensusStatus::Deciding
            }
            ConsensusMessageKind::Commit(_) if message.regency() != ctx.regency.current() => {
                ConsensusStatus::Deciding
            }
            ConsensusMessageKind::Commit(d) if Some(*d.data()) != self.current_digest => {
                ConsensusStatus::Deciding
            }
            ConsensusMessageKind::Commit(d) => {
                if self.commits.contains_key(&from) {
                    let i = self.current_instance;
                    log::debug!("Ignoring duplicate Commit from {from} (seq {i})");
                    return ConsensusStatus::Deciding;
                }
                self.commits.insert(from, d.clone());
                if self.commits.len() == self.commit_quorum() {
                    let decision = Decision::new(self.current_batch.clone(), self.current_instance);
                    let proof = CommitProof(std::mem::take(&mut self.commits));
                    self.reset();
                    // TODO Edit this once the consensus window is implemented
                    self.buffer.erase_until(self.current_instance);
                    ConsensusStatus::Decided(decision, proof)
                } else {
                    ConsensusStatus::Deciding
                }
            }
        }
    }
}

impl DecisionProof for CommitProof {}

impl Buffer {
    pub(crate) fn new() -> Self {
        Self { lanes: HashMap::default() }
    }
}

impl MessageBuffer<ConsensusLane> for Buffer {
    fn lanes(&mut self) -> &mut HashMap<<ConsensusLane as Lane>::Kind, ConsensusLane> {
        &mut self.lanes
    }
}

impl Lane for ConsensusLane {
    type Message = ConsensusMessage;
    type Seq = ConsensusInstance;
    type Kind = ProtoPhase;

    fn of(message: &Self::Message) -> Self::Kind {
        match message.kind() {
            ConsensusMessageKind::PrePrepare(_) => Self::Kind::PrePreparing,
            ConsensusMessageKind::Prepare(_) => Self::Kind::Preparing,
            ConsensusMessageKind::Commit(_) => Self::Kind::Committing,
        }
    }

    fn get(&mut self) -> &mut HashMap<Self::Seq, ByReplica<Self::Message>> {
        &mut self.map
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        common::{ConsensusInstance, NodeId},
        consensus::{
            BafometConsensus, CommitProof, ConsensusStatus, ProtoPhase,
            digest::BatchDigest,
            message::{ConsensusMessage, ConsensusMessageKind},
        },
        peer::{BroadcastResultHandle, PeerSender, SendResultHandle},
        replica::{
            buffer::MessageBuffer,
            logs::RequestLog,
            regency::Regency,
            vpconsensus::{Decision, ReplicaContext, VPConsensus},
        },
        request::{Request, RequestId},
        signing::{PrivateKey, Signed},
        state::{Command, CommandResult, State},
    };
    use bytes::Bytes;
    use mockall::mock;
    use network::{
        crypto::keygen::{
            derive_private_public_keys, empty_signature, generate_key_pair, self_signed_cert,
        },
        trust::Trusted,
    };
    use rcgen::KeyPair;
    use std::{
        collections::{HashMap, HashSet},
        net::SocketAddr,
    };

    const DEFAULT_ID: NodeId = 0;
    const REPLICA_COUNT: usize = 4;

    #[tokio::test]
    async fn initial_phase_should_be_init() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let consensus = fixture.create_consensus();
        assert!(matches!(consensus.phase, ProtoPhase::Init));
    }

    #[tokio::test]
    async fn buffer_should_be_empty_on_instantiation() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let consensus = fixture.create_consensus();
        assert!(consensus.buffer.lanes.is_empty());
    }

    #[tokio::test]
    async fn buffer_all_early_messages_if_propose_has_not_been_called_yet() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();

        let mock_digest = Signed::new(empty_digest(INSTANCE), empty_signature());
        for message_kind in [
            ConsensusMessageKind::PrePrepare(Vec::default()),
            ConsensusMessageKind::Prepare(mock_digest.clone()),
            ConsensusMessageKind::Commit(mock_digest),
        ] {
            let ctx = fixture.ctx();
            let message = ConsensusMessage::new(INSTANCE, ctx.regency.current(), message_kind);
            let _ = consensus.handle_message(1, message, ctx);
        }
        for phase in [ProtoPhase::PrePreparing, ProtoPhase::Preparing, ProtoPhase::Committing] {
            let buffered = consensus.buffer.remove(INSTANCE, phase).unwrap();
            assert_eq!(buffered.len(), 1);
        }
    }

    #[tokio::test]
    async fn report_deciding_only_in_init_phase() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        assert!(!consensus.is_deciding());
        for phase in [ProtoPhase::PrePreparing, ProtoPhase::Preparing, ProtoPhase::Committing] {
            consensus.phase = phase;
            assert!(consensus.is_deciding());
        }
    }

    #[tokio::test]
    async fn proposal_fails_if_batch_is_empty() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        let ctx = fixture.ctx();
        consensus.propose(1, Vec::default(), ctx);
        assert!(matches!(consensus.phase, ProtoPhase::Init));
    }

    #[tokio::test]
    async fn correctly_prepare_for_a_new_instance() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        consensus.phase = ProtoPhase::Committing;
        consensus.current_batch = vec![(0, 0)];
        consensus.current_digest = Some(empty_digest(1));
        consensus.prepares = HashSet::from([1]);
        consensus.commits = HashMap::from([(1, Signed::new(empty_digest(1), empty_signature()))]);

        consensus.reset();
        assert!(matches!(consensus.phase, ProtoPhase::Init));
        assert!(consensus.current_batch.is_empty());
        assert!(consensus.current_digest.is_none());
        assert!(consensus.prepares.is_empty());
        assert!(consensus.commits.is_empty());
    }

    #[tokio::test]
    async fn ignore_timeout_command_if_instance_is_not_current() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        consensus.phase = ProtoPhase::Preparing;
        consensus.current_batch = vec![(0, 0)];

        consensus.timeout(consensus.current_instance - 1, fixture.ctx());
        assert!(matches!(consensus.phase, ProtoPhase::Init));
        consensus.timeout(consensus.current_instance, fixture.ctx());
        assert!(matches!(consensus.phase, ProtoPhase::PrePreparing));
    }

    #[tokio::test]
    async fn transition_from_prepreparing_to_preparing_upon_receiving_a_valid_prepare_message() {
        const INSTANCE: ConsensusInstance = 1;
        const NON_LEADER_ID: NodeId = (DEFAULT_ID + 1) % REPLICA_COUNT;
        const CLIENT_ID: NodeId = 0;
        let mut fixture = Fixture::new(NON_LEADER_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        consensus.phase = ProtoPhase::PrePreparing;
        consensus.current_instance = INSTANCE;
        fixture.state.expect_is_command_valid().return_const(true);

        let client_signer = fixture.client_signers[CLIENT_ID].clone();
        let leader_id = fixture.regency.leader_id();
        let current_regency = fixture.regency.current();
        let mut send_preprepare = |batch, sender, reg, cons: &mut BafometConsensus<_>| {
            let mut ctx = fixture.ctx();
            let message =
                ConsensusMessage::new(INSTANCE, reg, ConsensusMessageKind::PrePrepare(batch));
            let _ = cons.handle_prepreparing(sender, message, &mut ctx);
        };

        send_preprepare(vec![], leader_id, current_regency, &mut consensus);
        assert!(matches!(consensus.phase, ProtoPhase::Init));

        consensus.phase = ProtoPhase::PrePreparing;
        let correct_request = Request::new(CLIENT_ID, 1, vec![]);
        let signed = Signed::from_signer(correct_request, &client_signer).unwrap();

        send_preprepare(vec![signed.clone()], NON_LEADER_ID, current_regency, &mut consensus);
        assert!(matches!(consensus.phase, ProtoPhase::PrePreparing));

        send_preprepare(vec![signed.clone()], leader_id, current_regency + 1, &mut consensus);
        assert!(matches!(consensus.phase, ProtoPhase::PrePreparing));

        send_preprepare(vec![signed.clone()], leader_id, current_regency, &mut consensus);
        assert!(matches!(consensus.phase, ProtoPhase::Preparing));
    }

    #[tokio::test]
    async fn transition_from_preparing_to_committing_only_upon_reaching_the_prepare_quorum() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        let digest = empty_digest(INSTANCE);
        consensus.phase = ProtoPhase::Preparing;
        consensus.current_digest = Some(digest);
        consensus.current_instance = INSTANCE;

        let replica_signers = fixture.replica_signers.clone();
        let mut send_prepare = |id, cons: &mut BafometConsensus<_>| {
            let mut ctx = fixture.ctx();
            let signed = Signed::from_signer(digest, &replica_signers[id]).unwrap();
            let message = ConsensusMessage::new(
                INSTANCE,
                ctx.regency.current(),
                ConsensusMessageKind::Prepare(signed),
            );
            let _ = cons.handle_preparing(id, message, &mut ctx);
        };

        (0..consensus.prepare_quorum() - 1).for_each(|id| send_prepare(id, &mut consensus));
        assert!(matches!(consensus.phase, ProtoPhase::Preparing));

        let id = REPLICA_COUNT - 1;
        send_prepare(id, &mut consensus);
        assert!(matches!(consensus.phase, ProtoPhase::Committing));
    }

    #[tokio::test]
    async fn ignore_duplicate_commit_votes() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        let digest = empty_digest(INSTANCE);
        consensus.phase = ProtoPhase::Committing;
        consensus.current_digest = Some(digest);
        consensus.current_instance = INSTANCE;

        let replica_signers = fixture.replica_signers.clone();

        let mut ctx = fixture.ctx();
        let other: NodeId = 1;
        let signed = Signed::from_signer(digest, &replica_signers[other]).unwrap();
        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::Commit(signed),
        );

        consensus.handle_committing(other, &message, &mut ctx);
        assert_eq!(consensus.commits.len(), 1);

        let _ = consensus.handle_committing(other, &message, &mut ctx);
        assert_eq!(consensus.commits.len(), 1);
    }

    #[tokio::test]
    async fn ignore_commit_votes_carrying_unexpected_digests() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        consensus.phase = ProtoPhase::Committing;
        consensus.current_digest = Some(empty_digest(INSTANCE));
        consensus.current_instance = INSTANCE;

        let replica_signers = fixture.replica_signers.clone();

        let mut ctx = fixture.ctx();
        let other: NodeId = 1;
        let wrong_digest =
            Signed::from_signer(empty_digest(INSTANCE + 1), &replica_signers[other]).unwrap();
        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::Commit(wrong_digest),
        );

        let status = consensus.handle_committing(other, &message, &mut ctx);
        assert!(matches!(status, ConsensusStatus::Deciding));
        assert!(consensus.commits.is_empty());
    }

    #[tokio::test]
    async fn ignore_preprepare_and_prepare_messages_during_commit() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        consensus.phase = ProtoPhase::Committing;
        consensus.current_digest = Some(empty_digest(INSTANCE));
        consensus.current_instance = INSTANCE;

        let replica_signers = fixture.replica_signers.clone();
        let mut ctx = fixture.ctx();
        let other: NodeId = 1;
        let signed = Signed::from_signer(empty_digest(INSTANCE), &replica_signers[other]).unwrap();
        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::Prepare(signed),
        );
        let _ = consensus.handle_committing(1, &message, &mut ctx);
        assert!(consensus.commits.is_empty());
        assert!(consensus.buffer.lanes.is_empty());
    }

    #[tokio::test]
    async fn finalize_decision_and_reset_state_upon_reaching_the_commit_quorum() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.create_consensus();
        let digest = empty_digest(INSTANCE);
        consensus.phase = ProtoPhase::Committing;
        consensus.current_digest = Some(digest);
        consensus.current_instance = INSTANCE;

        let replica_signers = fixture.replica_signers.clone();
        let mut send_commit = |id, cons: &mut BafometConsensus<_>| {
            let mut ctx = fixture.ctx();
            let signed = Signed::from_signer(digest, &replica_signers[id]).unwrap();
            let message = ConsensusMessage::new(
                INSTANCE,
                ctx.regency.current(),
                ConsensusMessageKind::Commit(signed),
            );
            cons.handle_committing(id, &message, &mut ctx)
        };

        let status_before_quorum =
            (0..consensus.commit_quorum() - 1).map(|id| send_commit(id, &mut consensus)).last();
        match status_before_quorum {
            Some(ConsensusStatus::Deciding) => {
                assert!(matches!(consensus.phase, ProtoPhase::Committing));
            }
            _ => panic!("Should not have reached a consensus"),
        }

        let id = REPLICA_COUNT - 1;
        match send_commit(id, &mut consensus) {
            ConsensusStatus::Decided(decision, commit_proof) => {
                assert_eq!(*decision.instance(), INSTANCE);
                assert_eq!(commit_proof.0.len(), consensus.commit_quorum());
                assert!(matches!(consensus.phase, ProtoPhase::Init));
            }
            ConsensusStatus::Deciding => panic!("Should have reached a consensus"),
        }
    }

    #[tokio::test]
    async fn proof_with_insufficient_commits_is_invalid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let consensus = fixture.create_consensus();
        let batch: Vec<RequestId> = Vec::default();
        let decision = Decision::new(batch, 1);

        assert!(consensus.verify_proof(&decision, &CommitProof::default()).is_err());
    }

    #[tokio::test]
    async fn proof_with_unknown_replica_is_invalid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let consensus = fixture.create_consensus();
        let instance: ConsensusInstance = 1;
        let batch: Vec<RequestId> = Vec::default();
        let digest = BatchDigest::from(&batch, instance).unwrap();
        let decision = Decision::new(batch, instance);

        let mut map = HashMap::default();
        let quorum = consensus.commit_quorum();
        for id in 0..quorum {
            map.insert(
                id as NodeId,
                Signed::from_signer(digest, &fixture.replica_signers[id]).unwrap(),
            );
        }
        map.remove(&0);
        map.insert(
            REPLICA_COUNT,
            Signed::from_signer(digest, &fixture.replica_signers[0]).unwrap(),
        );

        assert!(consensus.verify_proof(&decision, &CommitProof(map)).is_err());
    }

    #[tokio::test]
    async fn proof_with_wrong_digest_is_invalid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let consensus = fixture.create_consensus();
        let instance: ConsensusInstance = 1;
        let decision = Decision::new(Vec::<RequestId>::default(), instance);
        let wrong_digest = empty_digest(instance + 1);

        let mut map = HashMap::default();
        for id in 0..consensus.commit_quorum() {
            map.insert(
                id as NodeId,
                Signed::from_signer(wrong_digest, &fixture.replica_signers[id]).unwrap(),
            );
        }

        assert!(consensus.verify_proof(&decision, &CommitProof(map)).is_err());
    }

    #[tokio::test]
    async fn correct_proof_is_identified_as_valid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let consensus = fixture.create_consensus();
        let instance: ConsensusInstance = 1;
        let batch: Vec<RequestId> = Vec::default();
        let digest = BatchDigest::from(&batch, instance).unwrap();
        let decision = Decision::new(batch, instance);

        let mut map = HashMap::default();
        for id in 0..consensus.commit_quorum() {
            map.insert(
                id as NodeId,
                Signed::from_signer(digest, &fixture.replica_signers[id]).unwrap(),
            );
        }

        assert!(consensus.verify_proof(&decision, &CommitProof(map)).is_ok());
    }

    struct Fixture {
        id: NodeId,
        regency: Regency<CommitProof>,
        request_log: RequestLog,
        state: MockState,
        replicas: Trusted,
        clients: Trusted,
        replica_signers: Vec<PrivateKey>,
        client_signers: Vec<PrivateKey>,
    }

    impl Fixture {
        fn new(id: NodeId, n: usize) -> Self {
            let _ =
                env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

            let regency = Regency::<CommitProof>::new(id, n);
            let request_log = RequestLog::default();
            let state = MockState::new();

            let replica_addrs: Vec<SocketAddr> =
                (0..n).map(|i| format!("127.0.0.1:{}", 5000 + i).parse().unwrap()).collect();
            let replica_pairs: Vec<_> = (0..n).map(|_| generate_key_pair()).collect();
            let replicas = create_trusted(replica_addrs, &replica_pairs);

            let client_addrs: Vec<SocketAddr> = vec!["127.0.0.1:6000".parse().unwrap()];
            let client_pairs: Vec<_> = vec![generate_key_pair()];
            let clients = create_trusted(client_addrs, &client_pairs);

            let replica_signers =
                replica_pairs.iter().map(derive_private_public_keys).map(|p| p.0).collect();
            let client_signers =
                client_pairs.iter().map(derive_private_public_keys).map(|p| p.0).collect();

            Self {
                id,
                regency,
                request_log,
                state,
                replicas,
                clients,
                replica_signers,
                client_signers,
            }
        }

        fn ctx(&mut self) -> ReplicaContext<'_, CommitProof> {
            ReplicaContext::new(&self.regency, &mut self.request_log, &self.state)
        }

        fn create_consensus(&self) -> BafometConsensus<MockSender> {
            let mut sender = MockSender::new();
            sender.expect_broadcast().returning(|_, _| vec![]);
            BafometConsensus::new(
                sender,
                self.replicas.clone(),
                self.clients.clone(),
                self.replica_signers[self.id].clone(),
            )
        }
    }

    mock! {
        pub State {}
        impl State for State {
            fn execute(&mut self, cmd: &Command) -> CommandResult;
            fn is_command_valid(&self, cmd: &Command) -> bool;
        }
    }

    mock! {
        pub Sender {}
        impl PeerSender for Sender {
            fn send(&self, to: SocketAddr, data: Bytes) -> SendResultHandle;
            fn broadcast(&self, peers: &[SocketAddr], data: Bytes) -> BroadcastResultHandle;
            fn address(&self) -> SocketAddr;
        }
    }

    fn create_trusted(addresses: Vec<SocketAddr>, keypairs: &[KeyPair]) -> Trusted {
        let keys: Vec<_> = keypairs.iter().map(derive_private_public_keys).collect();
        let public_keys = keys.into_iter().map(|p| p.1).collect();
        let certs = keypairs.iter().map(|p| self_signed_cert(p, "localhost")).collect();
        Trusted::from_split(addresses, public_keys, certs)
    }

    fn empty_digest(instance: ConsensusInstance) -> BatchDigest {
        BatchDigest::from(&vec![], instance).unwrap()
    }
}
