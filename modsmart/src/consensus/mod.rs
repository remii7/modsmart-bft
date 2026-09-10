//! BFT consensus algorithm based on the one from the `bafomet` library by Tiago Carvalho (sug0).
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

pub mod factory;

mod digest;
mod message;

use std::collections::{HashMap, HashSet, hash_map};
use std::error::Error;

use crate::{
    buffer::{ByNode, Lane, MessageBuffer},
    common::{ConsensusInstance, NodeId},
    consensus::{
        digest::BatchDigest,
        message::{ConsensusMessage, ConsensusMessageKind},
    },
    peer::PeerSender,
    replica::{
        context::ReplicaContext,
        vpconsensus::{Decision, DecisionProof, VPConsensus},
    },
    request::RequestId,
    signing::{PrivateKey, Signed, Verifier},
    trust::Trusted,
};
use bytes::Bytes;
use serde_wrapper::serialize;

use serde::{Deserialize, Serialize};

/// Creates a [`ConsensusContext`] from the given `ConsensusManager`.
macro_rules! shared {
    ($self:ident) => {
        ConsensusContext {
            sender: &$self.sender,
            trusted_replicas: &$self.trusted_replicas,
            trusted_clients: &$self.trusted_clients,
            key: &$self.key,
        }
    };
}

const PAST_INSTANCES_TO_RETAIN: u64 = 1;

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
    /// Remaining available to respond to "delayed" replicas.
    PostCommitting,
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

/// Cryptographic proof made of `2f + 1` identical batch digests and associated to a consensus
/// decision.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CommitProof(HashMap<NodeId, Signed<BatchDigest>>);

/// VP-Consensus implementation that spawns a new [`BafometConsensus`] instance when a valid
/// proposal is made and keeps it in memory as long as its instance number `i == current` or `i ==
/// current - 1`, where `current` is the number of the last spawned instance.
pub struct ConsensusManager<S: PeerSender> {
    instances: HashMap<ConsensusInstance, BafometConsensus>,
    current: ConsensusInstance,
    sender: S,
    trusted_replicas: Trusted,
    trusted_clients: Trusted,
    key: PrivateKey,
    buffer: Buffer,
}

pub(crate) struct ConsensusContext<'a, S: PeerSender> {
    sender: &'a S,
    trusted_replicas: &'a Trusted,
    trusted_clients: &'a Trusted,
    key: &'a PrivateKey,
}

/// Contains the state of an active consensus instance.
struct BafometConsensus {
    phase: ProtoPhase,
    batch: Vec<RequestId>,
    batch_digest: Option<BatchDigest>,
    instance: ConsensusInstance,
    /// PREPARE votes received from replicas.
    prepares: HashSet<NodeId>,
    /// COMMIT digests received from replicas.
    commits: HashMap<NodeId, Signed<BatchDigest>>,
    cached_prepare: Option<ConsensusMessage>,
    cached_commit: Option<ConsensusMessage>,
}

/// Stores early consensus messages belonging to one specific kind and grouped by instance number.
#[derive(Default)]
struct ConsensusLane {
    map: HashMap<ConsensusInstance, ByNode<ConsensusMessage>>,
}

/// Buffer for early consensus messages grouped by phase.
struct Buffer {
    lanes: HashMap<ProtoPhase, ConsensusLane>,
}

impl<S: PeerSender> ConsensusManager<S> {
    /// Creates a new [`ConsensusManager`] with the given [`PeerSender`], sets of trusted replicas
    /// and clients, and private key for signing batch digests.
    pub(crate) fn new(
        sender: S, trusted_replicas: Trusted, trusted_clients: Trusted, key: PrivateKey,
    ) -> Self {
        Self {
            instances: HashMap::default(),
            current: 0,
            sender,
            trusted_replicas,
            trusted_clients,
            key,
            buffer: Buffer::new(),
        }
    }

    /// Erases all instances older than `current - 1`.
    fn erase_old_instances(&mut self) {
        self.instances.retain(|i, _| *i >= self.current - PAST_INSTANCES_TO_RETAIN);
    }
}

impl<S: PeerSender> VPConsensus for ConsensusManager<S> {
    type Protocol = ConsensusMessage;
    type Proof = CommitProof;

    fn propose(
        &mut self, instance: ConsensusInstance, batch: Vec<RequestId>,
        ctx: ReplicaContext<'_, Self::Proof>,
    ) {
        assert!(
            !self.is_deciding(),
            "Cannot propose a new batch while another instance is running"
        );
        assert!(
            instance > self.current,
            "Consensus instance {instance} is not newer than current ({})",
            self.current
        );
        assert!(!batch.is_empty(), "Batch for consensus instance {instance} is empty");

        self.current = instance;
        self.erase_old_instances();
        let mut cons = BafometConsensus::new(batch, instance);
        let buffered_preprepares = self.buffer.remove(instance, ProtoPhase::PrePreparing);
        cons.propose(buffered_preprepares, ctx, &shared!(self));
        self.instances.insert(instance, cons);
    }

    fn timeout(&mut self, instance: ConsensusInstance, ctx: ReplicaContext<'_, Self::Proof>) {
        // bafomet did this correctly by replicating BFT-SMaRt's approach, but I've already wasted
        // too much time on this project to readapt the entire thing and write tests for it
        if instance != self.current {
            return;
        }
        let hash_map::Entry::Occupied(entry) = self.instances.entry(instance) else {
            panic!("Timeout called on an instance that's yet to be spawned");
        };
        let batch = entry.remove().batch;
        let mut new_cons = BafometConsensus::new(batch, instance);
        let buffered_preprepares = self.buffer.remove(instance, ProtoPhase::PrePreparing);
        new_cons.propose(buffered_preprepares, ctx, &shared!(self));
        self.instances.insert(instance, new_cons);
        log::info!("Resuming instance {instance}");
    }

    fn handle_message(
        &mut self, from: NodeId, message: Self::Protocol, mut ctx: ReplicaContext<'_, Self::Proof>,
    ) -> Option<(Decision, Self::Proof)> {
        let instance = message.instance();
        if instance + PAST_INSTANCES_TO_RETAIN < self.current {
            return None;
        }

        self.buffer.insert(instance, message, from);

        let mut decision = None;
        let mut previous_phase = ProtoPhase::Init;
        let shared = shared!(self);
        for (instance, consensus) in &mut self.instances {
            if previous_phase == consensus.phase {
                continue;
            }
            previous_phase = consensus.phase;
            for messages in match consensus.phase {
                ProtoPhase::Init => vec![],
                ProtoPhase::PostCommitting => {
                    [ProtoPhase::PrePreparing, ProtoPhase::Preparing, ProtoPhase::Committing]
                        .into_iter()
                        .filter_map(|p| self.buffer.remove(*instance, p))
                        .collect()
                }
                p => self.buffer.remove(*instance, p).map_or(vec![], |buffered| vec![buffered]),
            } {
                // Keep processing messages even if a decision is made early
                if let d @ Some(_) = consensus.process(messages, &mut ctx, &shared) {
                    decision = d;
                }
            }
        }

        decision
    }

    fn verify_proof(
        &self, decision: &Decision, proof: &Self::Proof,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let quorum = shared!(self).commit_quorum();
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
        self.instances
            .get(&self.current)
            .is_some_and(|i| !matches!(i.phase, ProtoPhase::Init | ProtoPhase::PostCommitting))
    }
}

impl BafometConsensus {
    /// Starts a new consensus protocol tracker.
    #[must_use]
    pub fn new(batch: Vec<RequestId>, instance: ConsensusInstance) -> Self {
        Self {
            phase: ProtoPhase::Init,
            batch_digest: None,
            batch,
            instance,
            prepares: HashSet::default(),
            commits: HashMap::default(),
            cached_prepare: None,
            cached_commit: None,
        }
    }

    fn propose<S: PeerSender>(
        &mut self, buffered_preprepares: Option<HashMap<NodeId, ConsensusMessage>>,
        mut ctx: ReplicaContext<'_, CommitProof>, shared: &ConsensusContext<'_, S>,
    ) {
        match self.phase {
            ProtoPhase::Init => {
                self.phase = ProtoPhase::PrePreparing;
            }
            _ => return,
        }

        // Save the batch here so that, if synchronization occurs and this replica becomes the new
        // leader, it will be able to propose the same batch when timeout() is called
        if ctx.regency.my_id() == ctx.regency.leader_id() {
            let message = ConsensusMessage::new(
                self.instance,
                ctx.regency.current(),
                ConsensusMessageKind::PrePrepare(ctx.requests.get_by_id(&self.batch)),
            );
            if let Ok(message) = serialize(&message) {
                shared.sender.broadcast(shared.trusted_replicas.addresses(), Bytes::from(message));
            }
        // Case where propose() is called after the leader has already sent its PrePrepare
        // message
        } else if let Some(messages) = buffered_preprepares {
            for (from, message) in messages {
                let _ = self.handle_prepreparing(from, &message, &mut ctx, shared);
            }
        }
    }

    /// Processes a collection of consensus messages and may produce a decision.
    fn process<S: PeerSender>(
        &mut self, messages: HashMap<NodeId, ConsensusMessage>,
        ctx: &mut ReplicaContext<'_, CommitProof>, shared: &ConsensusContext<'_, S>,
    ) -> Option<(Decision, CommitProof)> {
        let mut decision = None;
        for (from, message) in messages {
            if let ConsensusStatus::Decided(d, proof) = match self.phase {
                ProtoPhase::Init => ConsensusStatus::Deciding,
                ProtoPhase::PrePreparing => self.handle_prepreparing(from, &message, ctx, shared),
                ProtoPhase::Preparing => self.handle_preparing(from, &message, ctx, shared),
                ProtoPhase::Committing => self.handle_committing(from, &message, ctx, shared),
                ProtoPhase::PostCommitting => {
                    self.handle_postcommitting(from, &message, ctx, shared)
                }
            } {
                decision = Some((d, proof));
            }
        }
        decision
    }

    fn handle_prepreparing<S: PeerSender>(
        &mut self, from: NodeId, message: &ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>, shared: &ConsensusContext<'_, S>,
    ) -> ConsensusStatus {
        match message.is_valid_preprepare(from, ctx, shared) {
            Ok(request_log_update) => ctx.requests.apply_update(request_log_update),
            Err(e) => {
                log::warn!("{e}");
                return ConsensusStatus::Deciding;
            }
        }

        let ConsensusMessageKind::PrePrepare(batch) = message.kind() else { panic!() };
        let ids: Vec<_> = batch.iter().map(|r| *r.data().id()).collect();
        let Ok(digest) = BatchDigest::from(&ids, self.instance) else {
            log::error!("Failed to generate digest for the current batch!");
            return ConsensusStatus::Deciding;
        };

        self.batch = ids;
        self.batch_digest = Some(digest);
        // leader can't vote for a PREPARE
        if ctx.regency.my_id() != ctx.regency.leader_id() {
            let signed_digest = Signed::from_signer(digest, shared.key).unwrap();
            let prepare = ConsensusMessage::new(
                self.instance,
                ctx.regency.current(),
                ConsensusMessageKind::Prepare(signed_digest),
            );
            if let Ok(prepare) = serialize(&prepare) {
                shared.sender.broadcast(shared.trusted_replicas.addresses(), Bytes::from(prepare));
            }
            self.cached_prepare = Some(prepare);
        }
        self.phase = ProtoPhase::Preparing;
        ConsensusStatus::Deciding
    }

    fn handle_preparing<S: PeerSender>(
        &mut self, from: NodeId, message: &ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>, shared: &ConsensusContext<'_, S>,
    ) -> ConsensusStatus {
        if !message.is_valid_prepare(from, self.batch_digest, ctx, shared) {
            return ConsensusStatus::Deciding;
        }

        self.prepares.insert(from);
        if self.prepares.len() >= shared.prepare_quorum() {
            let digest = self.batch_digest.expect("To Committing without a batch digest");
            let signed_digest = Signed::from_signer(digest, shared.key).unwrap();

            let commit = ConsensusMessage::new(
                self.instance,
                ctx.regency.current(),
                ConsensusMessageKind::Commit(signed_digest),
            );
            if let Ok(msg) = serialize(&commit) {
                shared.sender.broadcast(shared.trusted_replicas.addresses(), Bytes::from(msg));
            }
            self.cached_commit = Some(commit);
            self.phase = ProtoPhase::Committing;
        }
        ConsensusStatus::Deciding
    }

    fn handle_committing<S: PeerSender>(
        &mut self, from: NodeId, message: &ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>, shared: &ConsensusContext<'_, S>,
    ) -> ConsensusStatus {
        if !message.is_valid_commit(from, self.batch_digest, ctx, shared) {
            return ConsensusStatus::Deciding;
        }

        let ConsensusMessageKind::Commit(signed_digest) = message.kind() else { panic!() };
        if self.commits.contains_key(&from) {
            let i = self.instance;
            log::debug!("Ignoring duplicate Commit from {from} (seq {i})");
            return ConsensusStatus::Deciding;
        }
        self.commits.insert(from, signed_digest.clone());
        if self.commits.len() >= shared.commit_quorum() {
            let decision = Decision::new(self.batch.clone(), self.instance);
            let proof = CommitProof(self.commits.clone());
            self.phase = ProtoPhase::PostCommitting;
            ConsensusStatus::Decided(decision, proof)
        } else {
            ConsensusStatus::Deciding
        }
    }

    fn handle_postcommitting<S: PeerSender>(
        &mut self, from: NodeId, message: &ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>, shared: &ConsensusContext<'_, S>,
    ) -> ConsensusStatus {
        let to_send = match message.kind() {
            // Not sure how useful replying to an old PrePrepare is since it would have been sent by
            // a former leader before synchronization
            ConsensusMessageKind::PrePrepare(batch) => {
                let ids = batch.iter().map(|r| *r.data().id()).collect();
                if let Ok(digest) = BatchDigest::from(&ids, message.instance())
                    && self.batch_digest.unwrap() == digest
                    && message.is_valid_preprepare(from, ctx, shared).is_ok()
                {
                    self.cached_prepare.as_ref()
                } else {
                    None
                }
            }
            ConsensusMessageKind::Prepare(_) => {
                if message.is_valid_prepare(from, self.batch_digest, ctx, shared) {
                    self.cached_commit.as_ref()
                } else {
                    None
                }
            }
            ConsensusMessageKind::Commit(_) => None,
        };

        if let Some(to_send) = to_send
            && let Some(addr) = shared.trusted_replicas.addr(from)
            && let Ok(msg) = serialize(to_send)
        {
            shared.sender.send(addr, Bytes::from(msg));
        }
        ConsensusStatus::Deciding
    }
}

impl<S: PeerSender> ConsensusContext<'_, S> {
    /// Maximum number of faulty replicas tolerated by the algorithm.
    fn f(&self) -> usize {
        (self.trusted_replicas.len() - 1) / 3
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

    fn get(&mut self) -> &mut HashMap<Self::Seq, ByNode<Self::Message>> {
        &mut self.map
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        buffer::MessageBuffer,
        common::{ConsensusInstance, NodeId},
        consensus::{
            BafometConsensus, CommitProof, ConsensusContext, ConsensusManager, ConsensusStatus,
            ProtoPhase,
            digest::BatchDigest,
            message::{ConsensusMessage, ConsensusMessageKind},
        },
        peer::{BroadcastResultHandle, PeerSender, SendResultHandle},
        replica::{
            context::ReplicaContext,
            logs::RequestLog,
            regency::Regency,
            vpconsensus::{Decision, VPConsensus},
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
    use std::{collections::HashMap, net::SocketAddr};

    const DEFAULT_ID: NodeId = 0;
    const REPLICA_COUNT: usize = 4;

    #[tokio::test]
    async fn buffer_should_be_empty_on_instantiation() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let consensus = fixture.consensus_manager();
        assert!(consensus.buffer.lanes.is_empty());
    }

    #[tokio::test]
    async fn buffer_all_early_messages_if_propose_has_not_been_called_yet() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.consensus_manager();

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
    async fn report_deciding_only_while_in_init_and_postcommitting_phases() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.consensus_manager();
        assert!(!consensus.is_deciding());

        let ctx = fixture.ctx();
        consensus.propose(1, vec![(0, 1)], ctx);
        for phase in [ProtoPhase::PrePreparing, ProtoPhase::Preparing, ProtoPhase::Committing] {
            consensus.instances.get_mut(&1).unwrap().phase = phase;
            assert!(consensus.is_deciding());
        }
        for phase in [ProtoPhase::Init, ProtoPhase::PostCommitting] {
            consensus.instances.get_mut(&1).unwrap().phase = phase;
            assert!(!consensus.is_deciding());
        }
    }

    #[tokio::test]
    #[should_panic(expected = "Batch for consensus instance 1 is empty")]
    async fn proposal_fails_if_batch_is_empty() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.consensus_manager();
        let ctx = fixture.ctx();
        consensus.propose(1, Vec::default(), ctx);
    }

    #[tokio::test]
    async fn ignore_timeout_command_if_instance_is_not_current() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut consensus = fixture.consensus_manager();
        consensus.propose(2, vec![(0, 1)], fixture.ctx());
        consensus.instances.get_mut(&2).unwrap().phase = ProtoPhase::Committing;

        consensus.timeout(1, fixture.ctx());
        assert!(matches!(consensus.instances[&2].phase, ProtoPhase::Committing));
        consensus.timeout(2, fixture.ctx());
        assert!(matches!(consensus.instances[&2].phase, ProtoPhase::PrePreparing));
    }

    #[tokio::test]
    async fn transition_from_prepreparing_to_preparing_upon_receiving_a_valid_preprepare_message() {
        const INSTANCE: ConsensusInstance = 1;
        const NON_LEADER_ID: NodeId = (DEFAULT_ID + 1) % REPLICA_COUNT;
        const CLIENT_ID: NodeId = 0;
        let mut fixture = Fixture::new(NON_LEADER_ID, REPLICA_COUNT);
        let mut manager = fixture.consensus_manager();

        // Batch is going to be replaced anyway since this replica is not the leader
        manager.propose(INSTANCE, vec![(0, 1)], fixture.ctx());
        fixture.state.expect_is_command_valid().return_const(true);

        let client_signer = fixture.client_signers[CLIENT_ID].clone();
        let leader_id = fixture.regency.leader_id();
        let current_regency = fixture.regency.current();
        let shared = shared!(manager);
        let mut send_preprepare = |batch, sender, reg, cons: &mut BafometConsensus| {
            let mut ctx = fixture.ctx();
            let message =
                ConsensusMessage::new(INSTANCE, reg, ConsensusMessageKind::PrePrepare(batch));
            let _ = cons.handle_prepreparing(sender, &message, &mut ctx, &shared);
        };

        let correct_request = Request::new(CLIENT_ID, 1, vec![]);
        let signed = Signed::from_signer(correct_request, &client_signer).unwrap();
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();

        send_preprepare(vec![signed.clone()], NON_LEADER_ID, current_regency, consensus);
        assert!(matches!(consensus.phase, ProtoPhase::PrePreparing));

        send_preprepare(vec![signed.clone()], leader_id, current_regency + 1, consensus);
        assert!(matches!(consensus.phase, ProtoPhase::PrePreparing));

        send_preprepare(vec![signed.clone()], leader_id, current_regency, consensus);
        assert!(matches!(consensus.phase, ProtoPhase::Preparing));
    }

    #[tokio::test]
    async fn transition_from_preparing_to_committing_only_upon_reaching_the_prepare_quorum() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = fixture.consensus_manager();
        fixture.state.expect_is_command_valid().return_const(true);

        manager.propose(INSTANCE, vec![(0, 1)], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        let digest = empty_digest(INSTANCE);
        consensus.phase = ProtoPhase::Preparing;
        consensus.batch_digest = Some(digest);

        let replica_signers = fixture.replica_signers.clone();
        let shared = shared!(manager);
        let mut send_prepare = |id, cons: &mut BafometConsensus| {
            let mut ctx = fixture.ctx();
            let signed = Signed::from_signer(digest, &replica_signers[id]).unwrap();
            let message = ConsensusMessage::new(
                INSTANCE,
                ctx.regency.current(),
                ConsensusMessageKind::Prepare(signed),
            );
            let _ = cons.handle_preparing(id, &message, &mut ctx, &shared);
        };

        (0..shared.prepare_quorum() - 1).for_each(|id| send_prepare(id, consensus));
        assert!(matches!(consensus.phase, ProtoPhase::Preparing));

        let id = REPLICA_COUNT - 1;
        send_prepare(id, consensus);
        assert!(matches!(consensus.phase, ProtoPhase::Committing));
    }

    #[tokio::test]
    async fn ignore_duplicate_commit_votes() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = fixture.consensus_manager();

        manager.propose(INSTANCE, vec![(0, 1)], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        let digest = empty_digest(INSTANCE);
        consensus.phase = ProtoPhase::Committing;
        consensus.batch_digest = Some(digest);

        let replica_signers = fixture.replica_signers.clone();

        let mut ctx = fixture.ctx();
        let other: NodeId = 1;
        let signed = Signed::from_signer(digest, &replica_signers[other]).unwrap();
        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::Commit(signed),
        );
        let shared = shared!(manager);

        assert!(consensus.commits.is_empty());

        let _ = consensus.handle_committing(other, &message, &mut ctx, &shared);
        assert_eq!(consensus.commits.len(), 1);

        let _ = consensus.handle_committing(other, &message, &mut ctx, &shared);
        assert_eq!(consensus.commits.len(), 1);
    }

    #[tokio::test]
    async fn ignore_commit_votes_carrying_unexpected_digests() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = fixture.consensus_manager();

        manager.propose(INSTANCE, vec![(0, 1)], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        consensus.phase = ProtoPhase::Committing;
        consensus.batch_digest = Some(empty_digest(INSTANCE));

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

        let status = consensus.handle_committing(other, &message, &mut ctx, &shared!(manager));
        assert!(matches!(status, ConsensusStatus::Deciding));
        assert!(consensus.commits.is_empty());
    }

    #[tokio::test]
    async fn ignore_preprepare_and_prepare_messages_during_commit() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = fixture.consensus_manager();

        manager.propose(INSTANCE, vec![(0, 1)], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        consensus.phase = ProtoPhase::Committing;
        consensus.batch_digest = Some(empty_digest(INSTANCE));

        let replica_signers = fixture.replica_signers.clone();
        let mut ctx = fixture.ctx();
        let other: NodeId = 1;
        let signed = Signed::from_signer(empty_digest(INSTANCE), &replica_signers[other]).unwrap();

        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::PrePrepare(vec![]),
        );
        let _ = consensus.handle_committing(1, &message, &mut ctx, &shared!(manager));
        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::Prepare(signed.clone()),
        );
        let _ = consensus.handle_committing(1, &message, &mut ctx, &shared!(manager));
        assert!(consensus.commits.is_empty());
        assert!(manager.buffer.lanes.is_empty());
    }

    #[tokio::test]
    async fn transition_from_committing_to_postcommitting_upon_reaching_the_commit_quorum() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = fixture.consensus_manager();
        let digest = empty_digest(INSTANCE);

        manager.propose(INSTANCE, vec![(0, 1)], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        consensus.phase = ProtoPhase::Committing;
        consensus.batch_digest = Some(digest);

        let replica_signers = fixture.replica_signers.clone();
        let shared = shared!(manager);
        let mut send_commit = |id, cons: &mut BafometConsensus| {
            let mut ctx = fixture.ctx();
            let signed = Signed::from_signer(digest, &replica_signers[id]).unwrap();
            let message = ConsensusMessage::new(
                INSTANCE,
                ctx.regency.current(),
                ConsensusMessageKind::Commit(signed),
            );
            cons.handle_committing(id, &message, &mut ctx, &shared)
        };

        let status_before_quorum =
            (0..shared.commit_quorum() - 1).map(|id| send_commit(id, consensus)).last();
        match status_before_quorum {
            Some(ConsensusStatus::Deciding) => {
                assert!(matches!(consensus.phase, ProtoPhase::Committing));
            }
            _ => panic!("Should not have reached a consensus"),
        }

        let id = REPLICA_COUNT - 1;
        match send_commit(id, consensus) {
            ConsensusStatus::Decided(decision, commit_proof) => {
                assert_eq!(*decision.instance(), INSTANCE);
                assert_eq!(commit_proof.0.len(), shared.commit_quorum());
                assert!(matches!(consensus.phase, ProtoPhase::PostCommitting));
            }
            ConsensusStatus::Deciding => panic!("Should have reached a consensus"),
        }
    }

    #[tokio::test]
    async fn do_not_transition_to_any_other_state_while_in_postcommitting() {
        const INSTANCE: ConsensusInstance = 1;
        const CLIENT_ID: NodeId = 0;
        const OTHER: NodeId = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = fixture.consensus_manager();
        let client_signer = fixture.client_signers[CLIENT_ID].clone();
        manager.sender.expect_send().returning(|_, _| tokio::spawn(async { Ok(()) }));

        manager.propose(INSTANCE, vec![(0, 1)], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        consensus.phase = ProtoPhase::PostCommitting;
        consensus.batch_digest = Some(empty_digest(INSTANCE));

        let replica_signers = fixture.replica_signers.clone();
        let mut ctx = fixture.ctx();
        let signed_digest =
            Signed::from_signer(empty_digest(INSTANCE), &replica_signers[OTHER]).unwrap();
        let reg = ctx.regency.current();

        let correct_request = Request::new(CLIENT_ID, 1, vec![]);
        let signed_request = Signed::from_signer(correct_request, &client_signer).unwrap();

        let preprepare = ConsensusMessage::new(
            INSTANCE,
            reg,
            ConsensusMessageKind::PrePrepare(vec![signed_request]),
        );
        let prepare = ConsensusMessage::new(
            INSTANCE,
            reg,
            ConsensusMessageKind::Prepare(signed_digest.clone()),
        );
        let commit = ConsensusMessage::new(
            INSTANCE,
            reg,
            ConsensusMessageKind::Commit(signed_digest.clone()),
        );

        consensus.cached_prepare = Some(prepare.clone());
        consensus.cached_commit = Some(commit.clone());

        let _ = consensus.handle_postcommitting(OTHER, &preprepare, &mut ctx, &shared!(manager));
        assert!(matches!(consensus.phase, ProtoPhase::PostCommitting));
        let _ = consensus.handle_postcommitting(OTHER, &prepare, &mut ctx, &shared!(manager));
        assert!(matches!(consensus.phase, ProtoPhase::PostCommitting));
        let _ = consensus.handle_postcommitting(OTHER, &commit, &mut ctx, &shared!(manager));
        assert!(matches!(consensus.phase, ProtoPhase::PostCommitting));
    }

    #[tokio::test]
    async fn proof_with_insufficient_commits_is_invalid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let consensus = fixture.consensus_manager();
        let batch: Vec<RequestId> = Vec::default();
        let decision = Decision::new(batch, 1);

        assert!(consensus.verify_proof(&decision, &CommitProof::default()).is_err());
    }

    #[tokio::test]
    async fn proof_with_unknown_replica_is_invalid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let manager = fixture.consensus_manager();
        let instance: ConsensusInstance = 1;
        let batch: Vec<RequestId> = Vec::default();
        let digest = BatchDigest::from(&batch, instance).unwrap();
        let decision = Decision::new(batch, instance);

        let mut map = HashMap::default();
        let quorum = shared!(manager).commit_quorum();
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

        assert!(manager.verify_proof(&decision, &CommitProof(map)).is_err());
    }

    #[tokio::test]
    async fn proof_with_wrong_digest_is_invalid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let manager = fixture.consensus_manager();
        let instance: ConsensusInstance = 1;
        let decision = Decision::new(Vec::<RequestId>::default(), instance);
        let wrong_digest = empty_digest(instance + 1);

        let mut map = HashMap::default();
        for id in 0..shared!(manager).commit_quorum() {
            map.insert(
                id as NodeId,
                Signed::from_signer(wrong_digest, &fixture.replica_signers[id]).unwrap(),
            );
        }

        assert!(manager.verify_proof(&decision, &CommitProof(map)).is_err());
    }

    #[tokio::test]
    async fn correct_proof_is_identified_as_valid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let manager = fixture.consensus_manager();
        let instance: ConsensusInstance = 1;
        let batch: Vec<RequestId> = Vec::default();
        let digest = BatchDigest::from(&batch, instance).unwrap();
        let decision = Decision::new(batch, instance);

        let mut map = HashMap::default();
        for id in 0..shared!(manager).commit_quorum() {
            map.insert(
                id as NodeId,
                Signed::from_signer(digest, &fixture.replica_signers[id]).unwrap(),
            );
        }

        assert!(manager.verify_proof(&decision, &CommitProof(map)).is_ok());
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

        fn consensus_manager(&self) -> ConsensusManager<MockSender> {
            let mut sender = MockSender::new();
            sender.expect_broadcast().returning(|_, _| vec![]);
            ConsensusManager::new(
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
