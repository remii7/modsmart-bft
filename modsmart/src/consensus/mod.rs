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

mod digest;
mod message;

use std::collections::{HashMap, HashSet, hash_map};
use std::error::Error;

use crate::{
    buffer::{MessageBuffer, WithId},
    common::ConsensusInstance,
    consensus::{
        digest::BatchDigest,
        message::{ConsensusMessage, ConsensusMessageKind},
    },
    replica::{
        context::ReplicaContext,
        vpconsensus::{Decision, DecisionProof, VPConsensus},
    },
    request::RequestId,
    signing::Signed,
    trust::Trusted,
};
use bytes::Bytes;
use network::crypto::digest::Digest;
use network::crypto::signing::Signable;
use network::trust::NodeId;
use serialization::serialize;

use serde::{Deserialize, Serialize};

const PAST_INSTANCES_TO_RETAIN: u64 = 1;

/// Repreents the current phase of the consensus protocol.
#[derive(Clone, Copy, Eq, PartialEq, Hash, Debug)]
pub(crate) enum ProtoPhase {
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
pub struct ConsensusManager {
    instances: HashMap<ConsensusInstance, BafometConsensus>,
    current: ConsensusInstance,
    buffer: MessageBuffer<ConsensusInstance, ConsensusMessage>,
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

impl ConsensusManager {
    /// Creates a new [`ConsensusManager`].
    #[must_use]
    pub fn new() -> Self {
        Self { instances: HashMap::default(), current: 0, buffer: MessageBuffer::new() }
    }

    fn erase_old_instances(&mut self) {
        let oldest_valid = self.current.saturating_sub(PAST_INSTANCES_TO_RETAIN);
        self.instances.retain(|i, _| *i >= oldest_valid);
        self.buffer.erase_until(&oldest_valid);
    }
}

impl Default for ConsensusManager {
    fn default() -> Self {
        Self::new()
    }
}

impl VPConsensus for ConsensusManager {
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
            "Consensus instance {instance} is not higher than current ({})",
            self.current
        );
        assert!(!batch.is_empty(), "Batch for consensus instance {instance} is empty");

        self.current = instance;
        self.erase_old_instances();
        let mut cons = BafometConsensus::new(batch, instance);
        let buffered_preprepares = self.buffer.remove(&instance, &ProtoPhase::PrePreparing);
        cons.propose(buffered_preprepares, ctx);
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
        let buffered_preprepares = self.buffer.remove(&instance, &ProtoPhase::PrePreparing);
        new_cons.propose(buffered_preprepares, ctx);
        self.instances.insert(instance, new_cons);
        log::info!("Resuming instance {instance}");
    }

    fn finalize_instance_of(&mut self, decision: &Decision) {
        let i = *decision.instance();
        self.current = self.current.max(i);
        let Some(consensus) = self.instances.get_mut(&i) else { return };
        if matches!(consensus.phase, ProtoPhase::PostCommitting) {
            return;
        }

        consensus.batch = decision.value().iter().map(|r| *r.data().id()).collect();
        consensus.batch_digest = Some(BatchDigest::new(consensus.batch.iter(), i));
        consensus.phase = ProtoPhase::PostCommitting;
    }

    fn handle_message(
        &mut self, from: NodeId, message: Self::Protocol, mut ctx: ReplicaContext<'_, Self::Proof>,
    ) -> Option<(Decision, Self::Proof)> {
        let instance = message.instance();
        if instance < self.current.saturating_sub(PAST_INSTANCES_TO_RETAIN) {
            return None;
        }

        self.buffer.insert(instance, message, from);

        let mut decision = None;
        for (instance, consensus) in &mut self.instances {
            loop {
                let to_process: Vec<_> = match consensus.phase {
                    ProtoPhase::Init => vec![],
                    ProtoPhase::PostCommitting => {
                        [ProtoPhase::PrePreparing, ProtoPhase::Preparing, ProtoPhase::Committing]
                            .iter()
                            .filter_map(|p| self.buffer.remove(instance, p))
                            .collect()
                    }
                    p => self.buffer.remove(instance, &p).into_iter().collect(),
                };
                if to_process.is_empty() {
                    break;
                }
                for messages in to_process {
                    // Keep processing messages even if a decision is made early
                    if let d @ Some(_) = consensus.process(messages, &mut ctx) {
                        decision = d;
                    }
                }
            }
        }

        decision
    }

    fn verify_proof(
        &self, decision: &Decision, proof: &Self::Proof, replicas: &Trusted,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let quorum = commit_quorum(replicas.len());
        if proof.0.len() < quorum {
            return Err(format!("Not enough commits: {}/{}", proof.0.len(), quorum).into());
        }

        let expected =
            BatchDigest::new(decision.value().iter().map(|r| r.data().id()), *decision.instance());
        for (from, signed_digest) in &proof.0 {
            let (digest, signature) = (signed_digest.data(), signed_digest.signature());
            if digest != &expected {
                return Err("Mismatched digests in commit proof".into());
            }
            let Some(key) = replicas.public_key_by_id(*from) else {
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
    /// Starts a new consensus protocol tracker with the given instance number.
    /// The given batch will be proposed to other replicas if this replica is the leader, or on
    /// `timeout()` if this replica becomes the new leader after synchronization.
    #[must_use]
    fn new(batch: Vec<RequestId>, instance: ConsensusInstance) -> Self {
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

    fn propose(
        &mut self, buffered_preprepares: Option<HashMap<NodeId, ConsensusMessage>>,
        mut ctx: ReplicaContext<'_, CommitProof>,
    ) {
        match self.phase {
            ProtoPhase::Init => {
                self.phase = ProtoPhase::PrePreparing;
            }
            _ => return,
        }

        if ctx.regency.my_id() == ctx.regency.leader_id() {
            log::info!("Proposing batch of {} request(s)", self.batch.len());
            let message = ConsensusMessage::new(
                self.instance,
                ctx.regency.current(),
                ConsensusMessageKind::PrePrepare(ctx.requests.clone_by_id(self.batch.iter())),
            );
            if let Ok(message) = serialize(&message) {
                ctx.sender.broadcast(ctx.config.replicas.addresses(), Bytes::from(message));
            }
        // Case where propose() is called after the leader has already sent its PrePrepare message
        } else if let Some(messages) = buffered_preprepares {
            for (from, message) in messages {
                let _ = self.handle_prepreparing(from, &message, &mut ctx);
            }
        }
    }

    /// Processes a collection of consensus messages and, if the end of the `Committing` phase is
    /// reached, produces a decision. No further decisions are made during `PostCommitting`.
    fn process(
        &mut self, messages: HashMap<NodeId, ConsensusMessage>,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> Option<(Decision, CommitProof)> {
        let mut decision = None;
        for (from, message) in messages {
            if let ConsensusStatus::Decided(d, proof) = match self.phase {
                ProtoPhase::Init => ConsensusStatus::Deciding,
                ProtoPhase::PrePreparing => self.handle_prepreparing(from, &message, ctx),
                ProtoPhase::Preparing => self.handle_preparing(from, &message, ctx),
                ProtoPhase::Committing => self.handle_committing(from, &message, ctx),
                ProtoPhase::PostCommitting => self.handle_postcommitting(from, &message, ctx),
            } {
                decision = Some((d, proof));
            }
        }
        decision
    }

    fn handle_prepreparing(
        &mut self, from: NodeId, message: &ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> ConsensusStatus {
        match message.is_valid_preprepare(from, ctx) {
            Ok(request_log_update) => ctx.requests.apply_update(request_log_update),
            Err(e) => {
                log::warn!("{e}");
                return ConsensusStatus::Deciding;
            }
        }

        let ConsensusMessageKind::PrePrepare(batch) = message.kind() else { panic!() };
        let ids_iter = batch.iter().map(|r| r.data().id());
        let digest = BatchDigest::new(ids_iter.clone(), self.instance);

        self.batch = ids_iter.copied().collect();
        self.batch_digest = Some(digest);
        // leader can't vote for a PREPARE
        if ctx.regency.my_id() != ctx.regency.leader_id() {
            let signed_digest = Signed::with_signer(digest, &ctx.config.private_key).unwrap();
            let prepare = ConsensusMessage::new(
                self.instance,
                ctx.regency.current(),
                ConsensusMessageKind::Prepare(signed_digest),
            );
            if let Ok(prepare) = serialize(&prepare) {
                ctx.sender.broadcast(ctx.config.replicas.addresses(), Bytes::from(prepare));
            }
            self.cached_prepare = Some(prepare);
        }
        self.phase = ProtoPhase::Preparing;
        ConsensusStatus::Deciding
    }

    fn handle_preparing(
        &mut self, from: NodeId, message: &ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> ConsensusStatus {
        if !message.is_valid_prepare(from, self.batch_digest, ctx) {
            return ConsensusStatus::Deciding;
        }

        self.prepares.insert(from);
        if self.prepares.len() >= prepare_quorum(ctx.config.replicas.len()) {
            let digest = self.batch_digest.expect("To Committing without a batch digest");
            let signed_digest = Signed::with_signer(digest, &ctx.config.private_key).unwrap();

            let commit = ConsensusMessage::new(
                self.instance,
                ctx.regency.current(),
                ConsensusMessageKind::Commit(signed_digest),
            );
            if let Ok(msg) = serialize(&commit) {
                ctx.sender.broadcast(ctx.config.replicas.addresses(), Bytes::from(msg));
            }
            self.cached_commit = Some(commit);
            self.phase = ProtoPhase::Committing;
        }
        ConsensusStatus::Deciding
    }

    fn handle_committing(
        &mut self, from: NodeId, message: &ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> ConsensusStatus {
        if !message.is_valid_commit(from, self.batch_digest, ctx) {
            return ConsensusStatus::Deciding;
        }

        let ConsensusMessageKind::Commit(signed_digest) = message.kind() else { panic!() };
        if self.commits.contains_key(&from) {
            let i = self.instance;
            log::debug!("Ignoring duplicate Commit from {from} (instance {i})");
            return ConsensusStatus::Deciding;
        }
        self.commits.insert(from, signed_digest.clone());
        if self.commits.len() >= commit_quorum(ctx.config.replicas.len()) {
            let decision =
                Decision::new(ctx.requests.clone_by_id(self.batch.iter()), self.instance);
            let proof = CommitProof(self.commits.clone());
            self.phase = ProtoPhase::PostCommitting;
            ConsensusStatus::Decided(decision, proof)
        } else {
            ConsensusStatus::Deciding
        }
    }

    fn handle_postcommitting(
        &mut self, from: NodeId, message: &ConsensusMessage,
        ctx: &mut ReplicaContext<'_, CommitProof>,
    ) -> ConsensusStatus {
        let to_send = match message.kind() {
            // Not sure how useful replying to an old PrePrepare is since it would have been sent by
            // a former leader before synchronization
            ConsensusMessageKind::PrePrepare(batch) => {
                let ids = batch.iter().map(|r| r.data().id());
                let digest = BatchDigest::new(ids, message.instance());
                if self.batch_digest == Some(digest)
                    && message.is_valid_preprepare(from, ctx).is_ok()
                {
                    self.cached_prepare.as_ref()
                } else {
                    None
                }
            }
            ConsensusMessageKind::Prepare(_) => {
                if message.is_valid_prepare(from, self.batch_digest, ctx) {
                    self.cached_commit.as_ref()
                } else {
                    None
                }
            }
            ConsensusMessageKind::Commit(_) => None,
        };

        if let Some(to_send) = to_send
            && let Some(addr) = ctx.config.replicas.addr_by_id(from)
            && let Ok(msg) = serialize(to_send)
        {
            ctx.sender.send(addr, Bytes::from(msg));
        }
        ConsensusStatus::Deciding
    }
}

/// Maximum number of faulty replicas tolerated by the algorithm.
fn f(n: usize) -> usize {
    (n - 1) / 3
}

/// Number of PREPARE votes required to advance from Preparing to Committing.
#[inline]
fn prepare_quorum(n: usize) -> usize {
    2 * f(n)
}

/// Number of COMMIT votes required to reach a decision.
#[inline]
fn commit_quorum(n: usize) -> usize {
    2 * f(n) + 1
}

impl DecisionProof for CommitProof {}

impl Signable for CommitProof {
    fn digest(&self) -> Digest {
        let mut maker = Digest::maker();
        for (id, batch_digest) in &self.0 {
            maker.update(&id.to_be_bytes());
            maker.update(batch_digest.digest().as_bytes());
        }
        maker.finalize()
    }
}

impl WithId for ConsensusMessage {
    type Identifier = ProtoPhase;

    fn type_id(&self) -> Self::Identifier {
        match self.kind() {
            ConsensusMessageKind::PrePrepare(_) => Self::Identifier::PrePreparing,
            ConsensusMessageKind::Prepare(_) => Self::Identifier::Preparing,
            ConsensusMessageKind::Commit(_) => Self::Identifier::Committing,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        common::{ConsensusInstance, Sequence},
        consensus::{
            BafometConsensus, CommitProof, ConsensusManager, ConsensusStatus, ProtoPhase,
            commit_quorum,
            digest::BatchDigest,
            message::{ConsensusMessage, ConsensusMessageKind},
            prepare_quorum,
        },
        p2p::peer::{BroadcastResultHandle, PeerSender, SendResultHandle},
        replica::{
            config::ReplicaConfig,
            context::ReplicaContext,
            logs::RequestLog,
            regency::Regency,
            vpconsensus::{Decision, VPConsensus},
        },
        request::Request,
        signing::{PrivateKey, Signed},
        state::{Command, CommandResult, State},
        tests::common::MockFair,
    };
    use bytes::Bytes;
    use itertools::Itertools;
    use mockall::mock;
    use network::{
        crypto::{
            keygen::{derive_private_public_keys, empty_signature, generate_key_pair},
            signing::PublicKey,
        },
        trust::{NodeId, Trusted},
    };
    use rcgen::KeyPair;
    use std::{collections::HashMap, net::SocketAddr};

    const DEFAULT_ID: NodeId = 0;
    const REPLICA_COUNT: usize = 4;

    #[test]
    fn buffer_all_early_messages_if_propose_has_not_been_called_yet() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();

        let mock_digest = Signed::new(empty_digest(INSTANCE), empty_signature());
        for message_kind in [
            ConsensusMessageKind::PrePrepare(Vec::default()),
            ConsensusMessageKind::Prepare(mock_digest.clone()),
            ConsensusMessageKind::Commit(mock_digest),
        ] {
            let ctx = fixture.ctx();
            let message = ConsensusMessage::new(INSTANCE, ctx.regency.current(), message_kind);
            let _ = manager.handle_message(1, message, ctx);
        }
        for phase in [ProtoPhase::PrePreparing, ProtoPhase::Preparing, ProtoPhase::Committing] {
            let buffered = manager.buffer.remove(&INSTANCE, &phase).unwrap();
            assert_eq!(buffered.len(), 1);
        }
    }

    #[test]
    fn report_deciding_when_not_in_init_or_postcommitting() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();
        assert!(!manager.is_deciding());

        let request = fixture.mock_request(0, 1);
        let ctx = fixture.ctx();
        manager.propose(1, vec![*request.id()], ctx);
        for phase in [ProtoPhase::PrePreparing, ProtoPhase::Preparing, ProtoPhase::Committing] {
            manager.instances.get_mut(&1).unwrap().phase = phase;
            assert!(manager.is_deciding());
        }
        for phase in [ProtoPhase::Init, ProtoPhase::PostCommitting] {
            manager.instances.get_mut(&1).unwrap().phase = phase;
            assert!(!manager.is_deciding());
        }
    }

    #[test]
    #[should_panic(expected = "Batch for consensus instance 1 is empty")]
    fn proposal_fails_if_batch_is_empty() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let ctx = fixture.ctx();
        let mut manager = ConsensusManager::new();
        manager.propose(1, Vec::default(), ctx);
    }

    #[test]
    fn ignore_timeout_command_if_instance_is_not_current() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();
        manager.propose(2, vec![*fixture.mock_request(0, 1).id()], fixture.ctx());
        manager.instances.get_mut(&2).unwrap().phase = ProtoPhase::Committing;

        manager.timeout(1, fixture.ctx());
        assert!(matches!(manager.instances[&2].phase, ProtoPhase::Committing));
        manager.timeout(2, fixture.ctx());
        assert!(matches!(manager.instances[&2].phase, ProtoPhase::PrePreparing));
    }

    #[test]
    fn preserve_the_current_batch_on_timeout() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();
        let req_id = *fixture.mock_request(0, 1).id();
        manager.propose(1, vec![req_id], fixture.ctx());

        manager.timeout(1, fixture.ctx());
        assert_eq!(manager.instances[&1].batch, vec![req_id]);
        assert!(matches!(manager.instances[&1].phase, ProtoPhase::PrePreparing));
    }

    #[test]
    fn transition_from_prepreparing_to_preparing_upon_receiving_a_valid_preprepare_message() {
        const INSTANCE: ConsensusInstance = 1;
        const NON_LEADER_ID: NodeId = (DEFAULT_ID + 1) % REPLICA_COUNT;
        const CLIENT_ID: NodeId = 0;
        let mut fixture = Fixture::new(NON_LEADER_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();

        // Batch is going to be replaced anyway since this replica is not the leader
        let request = fixture.mock_request(CLIENT_ID, 1);
        manager.propose(INSTANCE, vec![*request.id()], fixture.ctx());
        fixture.state.expect_is_command_valid().return_const(true);

        let client_signer = fixture.client_signers[CLIENT_ID].clone();
        let leader_id = fixture.regency.leader_id();
        let current_regency = fixture.regency.current();
        let mut send_preprepare = |batch, sender, reg, cons: &mut BafometConsensus| {
            let mut ctx = fixture.ctx();
            let message =
                ConsensusMessage::new(INSTANCE, reg, ConsensusMessageKind::PrePrepare(batch));
            let _ = cons.handle_prepreparing(sender, &message, &mut ctx);
        };

        let signed = Signed::with_signer(request, &client_signer).unwrap();
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();

        send_preprepare(vec![signed.clone()], NON_LEADER_ID, current_regency, consensus);
        assert!(matches!(consensus.phase, ProtoPhase::PrePreparing));

        send_preprepare(vec![signed.clone()], leader_id, current_regency + 1, consensus);
        assert!(matches!(consensus.phase, ProtoPhase::PrePreparing));

        send_preprepare(vec![signed.clone()], leader_id, current_regency, consensus);
        assert!(matches!(consensus.phase, ProtoPhase::Preparing));
    }

    #[test]
    fn transition_from_preparing_to_committing_only_upon_reaching_the_prepare_quorum() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        fixture.state.expect_is_command_valid().return_const(true);

        let mut manager = ConsensusManager::new();
        manager.propose(INSTANCE, vec![*fixture.mock_request(0, 1).id()], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        let digest = empty_digest(INSTANCE);
        consensus.phase = ProtoPhase::Preparing;
        consensus.batch_digest = Some(digest);

        let prepare_quorum = prepare_quorum(fixture.config.replicas.len());

        let replica_signers = fixture.replica_signers.clone();
        let mut send_prepare = |id, cons: &mut BafometConsensus| {
            let mut ctx = fixture.ctx();
            let signed = Signed::with_signer(digest, &replica_signers[id]).unwrap();
            let message = ConsensusMessage::new(
                INSTANCE,
                ctx.regency.current(),
                ConsensusMessageKind::Prepare(signed),
            );
            let _ = cons.handle_preparing(id, &message, &mut ctx);
        };

        (0..prepare_quorum - 1).for_each(|id| send_prepare(id, consensus));
        assert!(matches!(consensus.phase, ProtoPhase::Preparing));

        let id = REPLICA_COUNT - 1;
        send_prepare(id, consensus);
        assert!(matches!(consensus.phase, ProtoPhase::Committing));
    }

    #[test]
    fn ignore_duplicate_commit_votes() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();

        manager.propose(INSTANCE, vec![*fixture.mock_request(0, 1).id()], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        let digest = empty_digest(INSTANCE);
        consensus.phase = ProtoPhase::Committing;
        consensus.batch_digest = Some(digest);

        let replica_signers = fixture.replica_signers.clone();

        let mut ctx = fixture.ctx();
        let other: NodeId = 1;
        let signed = Signed::with_signer(digest, &replica_signers[other]).unwrap();
        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::Commit(signed),
        );

        assert!(consensus.commits.is_empty());

        let _ = consensus.handle_committing(other, &message, &mut ctx);
        assert_eq!(consensus.commits.len(), 1);

        let _ = consensus.handle_committing(other, &message, &mut ctx);
        assert_eq!(consensus.commits.len(), 1);
    }

    #[test]
    fn ignore_commit_votes_carrying_unexpected_digests() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();

        manager.propose(INSTANCE, vec![*fixture.mock_request(0, 1).id()], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        consensus.phase = ProtoPhase::Committing;
        consensus.batch_digest = Some(empty_digest(INSTANCE));

        let replica_signers = fixture.replica_signers.clone();

        let mut ctx = fixture.ctx();
        let other: NodeId = 1;
        let wrong_digest =
            Signed::with_signer(empty_digest(INSTANCE + 1), &replica_signers[other]).unwrap();
        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::Commit(wrong_digest),
        );

        let status = consensus.handle_committing(other, &message, &mut ctx);
        assert!(matches!(status, ConsensusStatus::Deciding));
        assert!(consensus.commits.is_empty());
    }

    #[test]
    fn ignore_preprepare_and_prepare_messages_during_commit() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();

        manager.propose(INSTANCE, vec![*fixture.mock_request(0, 1).id()], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        consensus.phase = ProtoPhase::Committing;
        consensus.batch_digest = Some(empty_digest(INSTANCE));

        let replica_signers = fixture.replica_signers.clone();
        let mut ctx = fixture.ctx();
        let other: NodeId = 1;
        let signed = Signed::with_signer(empty_digest(INSTANCE), &replica_signers[other]).unwrap();

        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::PrePrepare(vec![]),
        );
        let _ = consensus.handle_committing(1, &message, &mut ctx);
        let message = ConsensusMessage::new(
            INSTANCE,
            ctx.regency.current(),
            ConsensusMessageKind::Prepare(signed.clone()),
        );
        let _ = consensus.handle_committing(1, &message, &mut ctx);
        assert!(consensus.commits.is_empty());
        assert!(matches!(consensus.phase, ProtoPhase::Committing));
    }

    #[test]
    fn transition_from_committing_to_postcommitting_upon_reaching_the_commit_quorum() {
        const INSTANCE: ConsensusInstance = 1;
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let digest = empty_digest(INSTANCE);

        let mut manager = ConsensusManager::new();
        manager.propose(INSTANCE, vec![*fixture.mock_request(0, 1).id()], fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        consensus.phase = ProtoPhase::Committing;
        consensus.batch_digest = Some(digest);

        let commit_quorum = commit_quorum(fixture.config.replicas.len());

        let replica_signers = fixture.replica_signers.clone();
        let mut send_commit = |id, cons: &mut BafometConsensus| {
            let mut ctx = fixture.ctx();
            let signed = Signed::with_signer(digest, &replica_signers[id]).unwrap();
            let message = ConsensusMessage::new(
                INSTANCE,
                ctx.regency.current(),
                ConsensusMessageKind::Commit(signed),
            );
            cons.handle_committing(id, &message, &mut ctx)
        };

        let status_before_quorum =
            (0..commit_quorum - 1).map(|id| send_commit(id, consensus)).last();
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
                assert_eq!(commit_proof.0.len(), commit_quorum);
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
        let client_signer = fixture.client_signers[CLIENT_ID].clone();
        let leader = fixture.regency.leader_id();
        fixture.state.expect_is_command_valid().return_const(true);
        fixture.sender.expect_send().returning(|_, _| tokio::spawn(async { Ok(()) }));

        let request = fixture.mock_request(CLIENT_ID, 1);
        let ids = [*request.id()];
        let signed_request = Signed::with_signer(request, &client_signer).unwrap();
        let digest = BatchDigest::new(ids.iter(), INSTANCE);

        let mut manager = ConsensusManager::new();
        manager.propose(INSTANCE, Vec::from(ids), fixture.ctx());
        let consensus = manager.instances.get_mut(&INSTANCE).unwrap();
        consensus.phase = ProtoPhase::PostCommitting;
        consensus.batch_digest = Some(digest);

        let replica_signers = fixture.replica_signers.clone();
        let mut ctx = fixture.ctx();
        let signed_digest = Signed::with_signer(digest, &replica_signers[OTHER]).unwrap();
        let reg = ctx.regency.current();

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

        for (from, msg) in [(leader, &preprepare), (OTHER, &prepare), (OTHER, &commit)] {
            let _ = consensus.handle_postcommitting(from, msg, &mut ctx);
            assert!(matches!(consensus.phase, ProtoPhase::PostCommitting));
        }
    }

    #[test]
    fn proof_with_insufficient_commits_is_invalid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let decision = Decision::new(vec![], 1);

        let manager = ConsensusManager::new();
        assert!(
            manager
                .verify_proof(&decision, &CommitProof::default(), &fixture.config.replicas)
                .is_err()
        );
    }

    #[test]
    fn proof_with_unknown_replica_is_invalid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let instance: ConsensusInstance = 1;
        let batch: Vec<Signed<Request>> = vec![];
        let digest = BatchDigest::new(batch.iter().map(|r| r.data().id()), instance);
        let decision = Decision::new(batch, instance);

        let mut map = HashMap::default();
        let quorum = commit_quorum(fixture.config.replicas.len());
        for (id, signer) in fixture.replica_signers.iter().take(quorum).enumerate() {
            map.insert(id, Signed::with_signer(digest, signer).unwrap());
        }
        map.remove(&0);
        map.insert(
            REPLICA_COUNT,
            Signed::with_signer(digest, &fixture.replica_signers[0]).unwrap(),
        );

        let manager = ConsensusManager::new();
        assert!(
            manager.verify_proof(&decision, &CommitProof(map), &fixture.config.replicas).is_err()
        );
    }

    #[test]
    fn proof_with_wrong_digest_is_invalid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let instance: ConsensusInstance = 1;
        let decision = Decision::new(vec![], instance);
        let wrong_digest = empty_digest(instance + 1);

        let mut map = HashMap::default();
        let quorum = commit_quorum(fixture.config.replicas.len());
        for (id, signer) in fixture.replica_signers.iter().take(quorum).enumerate() {
            map.insert(id, Signed::with_signer(wrong_digest, signer).unwrap());
        }

        let manager = ConsensusManager::new();
        assert!(
            manager.verify_proof(&decision, &CommitProof(map), &fixture.config.replicas).is_err()
        );
    }

    #[test]
    fn correct_proof_is_identified_as_valid() {
        let fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let instance: ConsensusInstance = 1;
        let batch: Vec<Signed<Request>> = vec![];
        let digest = BatchDigest::new(batch.iter().map(|r| r.data().id()), instance);
        let decision = Decision::new(batch, instance);

        let mut map = HashMap::default();
        let quorum = commit_quorum(fixture.config.replicas.len());
        for (id, signer) in fixture.replica_signers.iter().take(quorum).enumerate() {
            map.insert(id, Signed::with_signer(digest, signer).unwrap());
        }

        let manager = ConsensusManager::new();
        assert!(
            manager.verify_proof(&decision, &CommitProof(map), &fixture.config.replicas).is_ok()
        );
    }

    #[test]
    fn do_not_overflow_if_message_instance_is_max() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();
        let ctx = fixture.ctx();
        let digest = Signed::new(empty_digest(1), empty_signature());
        let msg = ConsensusMessage::new(
            ConsensusInstance::MAX,
            ctx.regency.current(),
            ConsensusMessageKind::Commit(digest),
        );
        assert!(manager.handle_message(1, msg, ctx).is_none());
    }

    #[test]
    fn buffered_messages_of_erased_instances_should_be_deleted() {
        let mut fixture = Fixture::new(DEFAULT_ID, REPLICA_COUNT);
        let mut manager = ConsensusManager::new();

        // Buffer message for instance 1
        let old_instance = 1;
        let ctx = fixture.ctx();
        let digest = Signed::new(empty_digest(old_instance), empty_signature());
        let msg = ConsensusMessage::new(
            old_instance,
            ctx.regency.current(),
            ConsensusMessageKind::Commit(digest),
        );
        let _ = manager.handle_message(1, msg, ctx);

        let new_instance = 3;
        manager.propose(new_instance, vec![*fixture.mock_request(0, 1).id()], fixture.ctx());
        assert!(manager.buffer.remove(&old_instance, &ProtoPhase::Committing).is_none());
    }

    #[test]
    fn instances_can_be_finalized_at_any_phase() {
        const INSTANCE: ConsensusInstance = 1;

        for phase in [ProtoPhase::PrePreparing, ProtoPhase::Preparing, ProtoPhase::Committing] {
            let request = Request::mock(mock_public_key(), 1);
            let mut manager = ConsensusManager::new();
            manager.current = INSTANCE;
            let mut consensus = BafometConsensus::new(vec![*request.id()], INSTANCE);
            consensus.phase = phase;
            manager.instances.insert(INSTANCE, consensus);
            assert!(manager.is_deciding());

            let decision = Decision::new(vec![Signed::new(request, empty_signature())], INSTANCE);
            manager.finalize_instance_of(&decision);
            assert!(!manager.is_deciding(), "Stuck at phase {phase:?}");
            assert_eq!(manager.current, INSTANCE);
        }
    }

    struct Fixture {
        regency: Regency<CommitProof>,
        request_log: RequestLog,
        state: MockState,
        replica_signers: Vec<PrivateKey>,
        client_signers: Vec<PrivateKey>,
        config: ReplicaConfig,
        sender: MockSender,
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

            let replica_signers: Vec<_> = replica_pairs
                .iter()
                .map(derive_private_public_keys)
                .sorted_by_key(|p| p.1)
                .map(|p| p.0)
                .collect();
            let client_signers = client_pairs
                .iter()
                .map(derive_private_public_keys)
                .sorted_by_key(|p| p.1)
                .map(|p| p.0)
                .collect();

            let config = ReplicaConfig::builder()
                .private_key(replica_signers[id].clone())
                .trusted_clients(clients)
                .trusted_replicas(replicas)
                .fairness_predicate(Box::new(MockFair { max_per_batch: 100 }))
                .build()
                .unwrap();

            let mut sender = MockSender::new();
            sender.expect_broadcast().returning(|_, _| vec![]);

            Self { regency, request_log, state, replica_signers, client_signers, config, sender }
        }

        fn ctx(&mut self) -> ReplicaContext<'_, CommitProof> {
            ReplicaContext::new(
                &self.regency,
                &mut self.request_log,
                &self.state,
                &self.config,
                &self.sender,
            )
        }

        fn mock_request(&self, client_idx: NodeId, seq: Sequence) -> Request {
            Request::mock(self.client_signers[client_idx].public_key(), seq)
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
        }
    }

    fn create_trusted(addresses: Vec<SocketAddr>, keypairs: &[KeyPair]) -> Trusted {
        let public_keys = keypairs.iter().map(derive_private_public_keys).map(|p| p.1);
        let merged: Vec<_> = addresses.into_iter().zip(public_keys).collect();
        Trusted::new(merged)
    }

    fn empty_digest(instance: ConsensusInstance) -> BatchDigest {
        BatchDigest::new([].iter(), instance)
    }

    fn mock_public_key() -> PublicKey {
        derive_private_public_keys(&generate_key_pair()).1
    }
}
