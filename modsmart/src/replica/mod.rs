//! Provides data structures and logic related to replica behavior across all phases of the
//! Mod-SMaRT algorithm.

pub mod config;
pub mod fair;
pub mod regency;
pub mod vpconsensus;

pub(crate) mod context;
mod timeout;

#[cfg(feature = "internals")]
pub mod logs;
#[cfg(not(feature = "internals"))]
pub(crate) mod logs;

#[cfg(feature = "internals")]
pub mod message;
#[cfg(not(feature = "internals"))]
mod message;

use std::{mem, net::SocketAddr};

use bytes::Bytes;
use network::{
    crypto::{auth::Authenticator, signing::Signed},
    peer::{PeerReceiver, PeerSender},
    trust::NodeId,
};
use serialization::{deserialize, serialize};

use crate::{
    replica::{
        config::ReplicaConfig,
        context::ReplicaContext,
        logs::{DecisionLog, RequestLog, RequestsById},
        message::{Forwarded, Synchronization},
        regency::{Regency, RegencyError, StopQuorum, StopQuorumThreshold},
        timeout::{Timer, TimerManager},
        vpconsensus::{Decision, VPConsensus},
    },
    request::{Reply, Request, RequestId},
    state::State,
};

/// Derives a [`ReplicaContext`] from the given `Replica`.
macro_rules! ctx {
    ($self:ident) => {
        ReplicaContext::new(
            &$self.regency,
            &mut $self.requests,
            &$self.state,
            $self.cfg.auth.as_ref(),
            &$self.sender,
        )
    };
}

/// Checks if the given log's signature and all its proofs are valid.
macro_rules! is_log_valid {
    ($self:ident, $from:ident, $log:ident) => {
        match $self.cfg.auth.replicas().public_key_by_id($from) {
            None => false,
            Some(key) => {
                key.verify($log).is_ok()
                    && $log.data().all(|(_, (d, p))| {
                        $self.consensus.verify_proof(d, p, &$self.cfg.auth.replicas()).is_ok()
                    })
            }
        }
    };
}

/// Returns a map corresponding to what the paper describes as the M' set, which contains valid
/// requests whose sequence number is strictly higher than the last one seen for the clients that
/// sent them.
macro_rules! make_m_prime {
    ($self:ident, $tmp:ident) => {
        $tmp.iter()
            .filter(|&r| {
                let request = r.1.data();
                let client_key = request.client();
                if !$self.cfg.auth.clients().is_trusted(client_key) {
                    return false;
                };
                client_key.verify(r.1).is_ok()
                    && request.sequence() > $self.requests.last_sequence(client_key)
            })
            .map(|r| (*r.0, r.1.clone()))
            .collect()
    };
}

/// Models a Mod-SMaRt replica holding a [`State`] (the service), a VP-Consensus implementation and
/// a [`PeerSender`] - [`PeerReceiver`] pair for communicating with trusted clients and replicas.
/// After instantiating `Replica`, call [`Replica::listen`] from inside a new async task to start
/// listening to incoming messages from clients and replicas in the system.
pub struct Replica<A, S, PS, PR, C>
where
    A: Authenticator,
    S: State,
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    consensus: C,
    cfg: ReplicaConfig<A>,
    state: S,
    sender: PS,
    receiver: PR,
    regency: Regency<C::Proof>,
    requests: RequestLog,
    timer: TimerManager,
    decision_log: DecisionLog<C::Proof>,
    pending_decisions: DecisionLog<C::Proof>,
}

impl<A, S, PS, PR, C> Replica<A, S, PS, PR, C>
where
    A: Authenticator,
    S: State,
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    /// Creates a new [`Replica`].
    ///
    /// For the system to work correctly, all replicas must be provided with [`Authenticator`]
    /// instances via [`ReplicaConfig`] containing identical sets of trusted replicas and clients,
    /// and also identical [`VPConsensus`] and [`State`] implementations.
    /// `Authenticator` also needs to carry a valid private key corresponding to this replica's
    /// public key in the replica trusted set.
    ///
    /// # Panics
    ///
    /// Will panic if the private key in the given `Authenticator` does not have a corresponding
    /// public key in the trusted replica set.
    pub fn new(consensus: C, cfg: ReplicaConfig<A>, state: S, peer: (PS, PR)) -> Self {
        let id = cfg.auth.replicas().id_by_public_key(&cfg.auth.private_key().public_key()).expect(
            "This replica's private key has no corresponding public key in the given trusted set",
        );
        let regency = Regency::new(id, cfg.auth.replicas().len());
        let timer = TimerManager::new(cfg.timeout_buffer_size, cfg.request_timeout);
        let requests = RequestLog::new(cfg.max_request_sequence_delta);
        let (sender, receiver) = peer;
        Self {
            consensus,
            cfg,
            state,
            sender,
            receiver,
            regency,
            requests,
            timer,
            decision_log: DecisionLog::new(),
            pending_decisions: DecisionLog::new(),
        }
    }

    /// Listens to incoming messages from clients and other replicas.
    /// It is meant to run as an async task via [`tokio::spawn`].
    pub async fn listen(&mut self) {
        log::info!("r{}: now listening", self.regency.my_id());

        let bufsize = self.cfg.timeout_buffer_size;
        let mut timeouts = Vec::<Timer>::with_capacity(bufsize);
        loop {
            tokio::select! {
                Some(buffered) = self.regency.recv_buffered() => {
                    for (replica, message) in buffered {
                        self.handle_synchronization_message(message, replica);
                    }
                },
                _ = self.timer.rx_timeout.recv_many(&mut timeouts, bufsize) => {
                    let first = timeouts.iter().filter(|t| t.is_first()).map(Timer::id);
                    let second = timeouts.iter().filter(|t| t.is_second()).map(Timer::id);
                    self.handle_first_timeouts(first);
                    self.handle_second_timeouts(second);
                    timeouts.clear();
                },
                Some(msg) = self.receiver.recv() => {
                    if let Ok(request) = deserialize::<Signed<Request>>(&msg.data) {
                        self.handle_request(request);
                        continue;
                    }

                    let Some(id) = self.cfg.auth.replicas().id_by_addr(msg.source) else {
                        continue;
                    };

                    if let Ok(sync) = deserialize::<Synchronization<C::Proof>>(&msg.data) {
                        self.handle_synchronization_message(sync, id);
                    } else if let Ok(cons) = deserialize::<C::Protocol>(&msg.data) {
                        self.handle_consensus_message(cons, id);
                    } else if let Ok(fwd) = deserialize::<Forwarded>(&msg.data) {
                        self.handle_forwarded(fwd, id);
                    }
                },
            }
        }
    }

    /// Implementation of `RequestReceived` from algorithm 2, line 20.
    fn handle_request(&mut self, request: Signed<Request>) {
        let added_ids = match self.requests.try_add(request, self.cfg.auth.clients(), &self.state) {
            Ok(a) => a,
            Err(e) => {
                log::info!("{e}");
                return;
            }
        };
        if self.regency.is_changing() {
            log::debug!("VP-Propose delayed due to ongoing regency change");
            return;
        }
        for request_id in added_ids {
            self.timer.start(Timer::first(request_id));
        }
        self.try_propose();
    }

    /// Implementation of the event handler that may trigger VP-Propose from algorithm 2, line 3.
    fn try_propose(&mut self) {
        let no_requests = self.requests.to_order().is_empty();
        if no_requests || self.regency.is_changing() || self.consensus.is_deciding() {
            return;
        }

        let batch = self.cfg.fairness_predicate.select_batch(self.requests.to_order());
        if batch.is_empty() {
            log::error!("Selected an empty batch while there are still pending requests");
            return;
        }
        let instance = self.decision_log.highest_instance() + 1;
        self.consensus.propose(instance, batch, ctx!(self));
    }

    /// Forwards a consensus protocol message to the VP-Consensus module and, if the instance has
    /// completed, it processes its decision.
    fn handle_consensus_message(&mut self, message: C::Protocol, from: NodeId) {
        if let Some(decision) = self.consensus.handle_message(from, message, ctx!(self)) {
            self.handle_decision(decision);
        }
    }

    /// Implementation of the VP-Decide handler from algorithm 2, line 7.
    fn handle_decision(&mut self, entry: (Decision, C::Proof)) {
        if self.regency.is_changing() {
            self.pending_decisions.insert(entry);
            return;
        }

        let (decision, proof) = entry;
        self.timer.cancel_all(decision.value().iter().map(|r| r.data().id()));

        for request in decision.value() {
            let (client, sequence) = (request.data().client(), request.data().sequence());
            self.requests.remove(request.data().id());
            let Some(client_addr) = self.cfg.auth.clients().addr_by_public_key(client) else {
                log::error!("Unknown client key in decision!");
                continue;
            };
            let result = self.state.execute(request.data().command());
            let reply = Reply::new(self.regency.my_id(), sequence, result);
            if let Ok(reply) = serialize(&reply) {
                self.sender.send(client_addr, Bytes::from(reply));
            }
            self.requests.try_update_last_sequence(client, sequence);
        }

        self.consensus.finalize_instance_of(&decision);
        self.decision_log.insert((decision, proof));
        self.requests.discard_old_buffered_requests();
        // Calling VP-Propose as there's no active consensus anymore and new requests may have
        // arrived in the meantime.
        self.try_propose();
    }

    /// Callback executed when the first timer associated with the given requests has elapsed.
    /// Forwards the given requests to all replicas and starts a second timer for each of them.
    fn handle_first_timeouts<'a>(&mut self, timeouts: impl Iterator<Item = &'a RequestId> + Clone) {
        let to_forward = self.requests.clone_by_id(timeouts.clone());
        if to_forward.is_empty() {
            return;
        }
        let Ok(msg) = serialize(&Forwarded(to_forward)) else {
            return;
        };
        self.sender.broadcast(self.cfg.auth.replicas().addresses(), Bytes::from(msg));
        for id in timeouts {
            self.timer.start(Timer::second(*id));
        }
    }

    /// Callback executed when the second timer associated with the given requests has elapsed.
    /// Triggers a leader change.
    fn handle_second_timeouts<'a>(&mut self, timeouts: impl Iterator<Item = &'a RequestId>) {
        let requests: RequestsById =
            timeouts.map(|id| (*id, self.requests.to_order()[id].clone())).collect();
        if requests.is_empty() {
            return;
        }
        self.try_start_regency_change(requests);
    }

    /// Implementation of `StartRegencyChange` from algorithm 3, line 5.
    fn try_start_regency_change(&mut self, timed_out: RequestsById) {
        if self.regency.try_force_change().is_err() {
            return;
        }
        self.timer.cancel_all(self.requests.ids());
        let stop_message = Synchronization::<C::Proof>::Stop(self.regency.next(), timed_out);
        if let Ok(stop_message) = serialize(&stop_message) {
            self.sender.broadcast(self.cfg.auth.replicas().addresses(), Bytes::from(stop_message));
        }
        log::info!("Beginning synchronization");
    }

    /// Processes the given forwarded requests following a timeout.
    fn handle_forwarded(&mut self, forwarded: Forwarded, sender: NodeId) {
        log::debug!("{} request(s) forwarded by r{}", forwarded.0.len(), sender);
        for request in forwarded.0 {
            self.handle_request(request);
        }
    }

    /// Handles messages exchanged among replicas during the synchronization phase in algorithm 3.
    fn handle_synchronization_message(&mut self, msg: Synchronization<C::Proof>, sender: NodeId) {
        match msg {
            Synchronization::Stop(_, _) => self.handle_stop(msg, sender),
            Synchronization::StopData(_, _) => self.handle_stopdata(msg, sender),
            Synchronization::Sync(_, _) => self.handle_sync(msg, sender),
        }
    }

    /// Processes a Stop message sent by a replica.
    /// As soon as [`Regency::try_gather_stop`] signals that the final Stop quorum has been
    /// reached, this replica will build the M' set of requests and then send a `StopData` message.
    fn handle_stop(&mut self, stop: Synchronization<C::Proof>, sender: NodeId) {
        match self.regency.try_gather_stop(stop, sender) {
            Err(RegencyError::OutOfSync(expected, got)) => {
                log::warn!("Invalid Stop from r{sender}: expected regency {expected}, got {got}");
            }
            Err(RegencyError::UnexpectedVariant | _) | Ok((StopQuorum::NotReached, _)) => (),
            Ok((StopQuorum::Reached(threshold, tmp), event)) => {
                let m_prime: RequestsById = make_m_prime!(self, tmp);
                match threshold {
                    StopQuorumThreshold::GreaterThanF => {
                        self.try_start_regency_change(m_prime.clone());
                        self.requests.extend(m_prime);
                        return;
                    }
                    StopQuorumThreshold::GreaterThan2F => {
                        self.regency.advance_to_next_state(event);
                        self.requests.extend(m_prime);
                        log::info!("New leader: r{}", self.regency.leader_id());
                    }
                }

                for request_id in self.requests.ids() {
                    self.timer.start(Timer::first(*request_id));
                }

                let key = self.cfg.auth.private_key();
                let reg = self.regency.current();
                let Ok(signed_log) = key.signed(self.decision_log.clone()) else {
                    log::error!("Failed to sign log to be included in StopData!");
                    return;
                };
                if let Ok(stopdata) = serialize(&Synchronization::StopData(reg, signed_log)) {
                    self.sender.send(self.leader_addr(), Bytes::from(stopdata));
                }
            }
        }
    }

    /// Processes a `StopData` message sent by a replica.
    /// As soon as [`Regency::try_gather_stopdata`] signals that the `StopData` quorum has been
    /// reached, this replica will broadcast its Sync message to the others.
    fn handle_stopdata(&mut self, stopdata: Synchronization<C::Proof>, sender: NodeId) {
        let predicate = |from, l: &Signed<DecisionLog<C::Proof>>| is_log_valid!(self, from, l);
        let logs = match self.regency.try_gather_stopdata(stopdata, sender, predicate) {
            Err(RegencyError::OutOfSync(expected, got)) => {
                log::warn!(
                    "Invalid StopData from r{sender}: expected regency {expected}, got {got}"
                );
                return;
            }
            Err(RegencyError::InvalidLog) => {
                log::warn!("Invalid StopData from r{sender}: log is not valid");
                return;
            }
            Err(RegencyError::UnexpectedVariant | _) | Ok((None, _)) => return,
            Ok((Some(res), event)) => {
                self.regency.advance_to_next_state(event);
                res
            }
        };
        let sync_msg = Synchronization::Sync(self.regency.current(), logs);
        if let Ok(sync_msg) = serialize(&sync_msg) {
            self.sender.broadcast(self.cfg.auth.replicas().addresses(), Bytes::from(sync_msg));
        }
    }

    /// Processes a Sync message sent by the leader and ends the synchronization phase if the given
    /// message is valid.
    fn handle_sync(&mut self, sync: Synchronization<C::Proof>, sender: NodeId) {
        let predicate = |from, l: &Signed<DecisionLog<C::Proof>>| is_log_valid!(self, from, l);
        let (largest_sync, _) = match self.regency.try_gather_sync(sync, sender, predicate) {
            Err(RegencyError::WrongLeader) => {
                let leader = self.regency.leader_id();
                log::warn!("Invalid Sync from r{sender}: current leader is r{leader}");
                return;
            }
            Err(RegencyError::OutOfSync(expected, got)) => {
                log::warn!("Invalid Sync from r{sender}: expected regency {expected}, got {got}");
                return;
            }
            Err(RegencyError::UnexpectedVariant | _) | Ok((None, _)) => return,
            Ok((Some(res), event)) => {
                self.regency.advance_to_next_state(event);
                res
            }
        }
        .into();

        // self.decision_log can be ignored because all of its decisions have obviously already
        // been processed
        for (instance, decision) in largest_sync
            .into_underlying()
            .into_iter()
            .chain(mem::take(&mut self.pending_decisions).into_underlying())
        {
            if instance > self.decision_log.highest_instance() {
                self.handle_decision(decision);
            }
        }

        log::info!("Ending synchronization");
        self.consensus.timeout(self.decision_log.highest_instance() + 1, ctx!(self));
        self.try_propose();
    }

    /// Returns the address of the current leader.
    fn leader_addr(&self) -> SocketAddr {
        self.cfg.auth.replicas().addr_by_id(self.regency.leader_id()).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use itertools::Itertools;
    use network::{
        crypto::{
            keygen::{derive_private_public_keys, generate_key_pair},
            signing::{PrivateKey, PublicKey, Signed},
        },
        peer::*,
        trust::{NodeId, Trusted},
    };
    use serde::Serialize;
    use serialization::{deserialize, serialize};
    use std::{
        collections::{HashMap, HashSet},
        net::SocketAddr,
        sync::Arc,
        time::Duration,
    };
    use tokio::{sync::mpsc, task::JoinHandle};

    use crate::{
        common::{self, RegencyNumber, Sequence},
        replica::{
            Replica, Synchronization,
            config::{ReplicaConfig, ReplicaConfigBuilder},
            logs::DecisionLog,
            message::Forwarded,
            vpconsensus::{Decision, MockVPConsensus, test::MockProof},
        },
        request::{Reply, Request, RequestId},
        state::MockState,
        tests::common::{
            MockAuthenticator, MockFair, MockReceiver, MockSender, assert_task_does_not_panic,
        },
    };

    const REPLICA_ID_COUNT: usize = 4;
    const SYNCHRONIZATION_QUORUM: usize = REPLICA_ID_COUNT - 1;

    const DEFAULT_ASSERT_WAIT: Duration = Duration::from_millis(200);
    const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(100);
    const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
    const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;

    const CHANNEL_SIZE: usize = 32;

    #[tokio::test]
    async fn reject_request_if_client_is_unknown() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(0);
        set_default_consensus_expectations(&mut replica);
        replica.consensus.expect_propose().never();
        let (client_to_replica, task) = run_replica(replica);

        // Unknown client sends its request
        let (unknown_privkey, unknown_pubkey) = derive_private_public_keys(&generate_key_pair());
        let req = Request::mock(unknown_pubkey, 1);
        let req = unknown_privkey.signed(req).unwrap();
        client_to_replica.send(serialize_message(req, fixture.client_addr)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_forwarded_request_if_proof_is_invalid() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(0);
        set_default_consensus_expectations(&mut replica);
        replica.consensus.expect_propose().never();
        let (replica_to_replica, task) = run_replica(replica);

        // A faulty replica signs the request, then wraps it in a FORWARDED message
        let (priv_key, _) = derive_private_public_keys(&generate_key_pair());
        let req = Request::mock(fixture.client_id, 1);
        let req = priv_key.signed(req).unwrap();
        let forwarded = Forwarded(vec![req]);
        let addr = fixture.replica_infos.addr_by_id(1).unwrap();
        replica_to_replica.send(serialize_message(forwarded, addr)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_sync_if_regency_num_is_wrong_or_logs_are_invalid() {
        const MY_ID: NodeId = 1;
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(MY_ID);
        set_default_consensus_expectations(&mut replica);

        let replica_to_replica = replica.receiver.configure_mock_recv(CHANNEL_SIZE);
        // Expected to execute once upon reaching the Stop quorum.
        replica.sender.expect_send().return_once(|_, msg| {
            assert!(deserialize::<Reply>(&msg).is_err(), "Made it past the sync phase");
            tokio::spawn(async { Ok(()) })
        });
        // Executed once upon reaching the StopData quorum
        replica.sender.expect_broadcast().return_once(|_, _| vec![]);
        let _ = replica.regency.try_force_change();
        let next_regency = replica.regency.next();
        let send_sync = async |regency: RegencyNumber,
                               leader: SocketAddr,
                               log: Signed<DecisionLog<MockProof>>| {
            for _ in 0..SYNCHRONIZATION_QUORUM {
                let mut logs = HashMap::new();
                logs.insert(MY_ID, log.clone());
                let sync = Synchronization::<MockProof>::Sync(regency, logs);
                replica_to_replica.send(serialize_message(sync, leader)).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            replica.listen().await;
        });

        send_stops_to_reach_quorum(&fixture, &replica_to_replica, next_regency).await;
        // Send 3 StopData messages to reach the n-f quorum
        for (i, addr) in
            fixture.replica_infos.addresses().iter().take(SYNCHRONIZATION_QUORUM).enumerate()
        {
            let signed_log = fixture.replica_signers[i].signed(DecisionLog::new()).unwrap();
            let stopdata = Synchronization::<MockProof>::StopData(next_regency, signed_log);
            replica_to_replica.send(serialize_message(stopdata, *addr)).await.unwrap();
        }

        let my_addr = fixture.replica_infos.addr_by_id(MY_ID).unwrap();
        // Wrong leader
        let leader = fixture.replica_infos.addr_by_id(0).unwrap();
        let signed_log = fixture.replica_signers[0].signed(DecisionLog::new()).unwrap();
        send_sync(next_regency, leader, signed_log).await;
        // Wrong regency number
        let wrong_reg = 0;
        let signed_log = fixture.replica_signers[MY_ID].signed(DecisionLog::new()).unwrap();
        send_sync(wrong_reg, my_addr, signed_log.clone()).await;
        // Malformed log with a missing sequence number
        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Valid));
        log.insert((Decision::new(vec![], 3), MockProof::Valid));
        let signed_log = fixture.replica_signers[MY_ID].signed(log).unwrap();
        send_sync(next_regency, my_addr, signed_log).await;

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_log_is_invalid() {
        // Proper leader
        const MY_ID: NodeId = 1;
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(MY_ID);
        set_default_consensus_expectations(&mut replica);

        let replica_to_replica = replica.receiver.configure_mock_recv(CHANNEL_SIZE);
        // Executed once upon reaching the quorum
        replica.sender.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        replica.sender.expect_broadcast().never();
        let _ = replica.regency.try_force_change();
        let next_regency = replica.regency.next();
        let send_stopdata = async |log: DecisionLog<MockProof>, invalid_signatures: bool| {
            // Send 3 StopData messages to ensure that the malformed logs are not counted
            // towards the StopData quorum
            for (i, addr) in
                fixture.replica_infos.addresses().iter().take(SYNCHRONIZATION_QUORUM).enumerate()
            {
                let (wrong_priv_key, _) = derive_private_public_keys(&generate_key_pair());
                let key =
                    if invalid_signatures { &wrong_priv_key } else { &fixture.replica_signers[i] };
                let signed_log = key.signed(log.clone()).unwrap();
                let stopdata = Synchronization::<MockProof>::StopData(next_regency, signed_log);
                replica_to_replica.send(serialize_message(stopdata, *addr)).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            replica.listen().await;
        });

        send_stops_to_reach_quorum(&fixture, &replica_to_replica, next_regency).await;
        // Send 3 logs missing a consensus instance
        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Valid));
        log.insert((Decision::new(vec![], 3), MockProof::Valid));
        send_stopdata(log, false).await;
        // Send 3 logs containing a decision whose proof is invalid
        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Invalid));
        send_stopdata(log, false).await;
        // Send 3 logs signed with the wrong key
        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Valid));
        send_stopdata(log, true).await;

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_regency_number_is_wrong() {
        // Proper leader
        const MY_ID: NodeId = 1;
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(MY_ID);
        set_default_consensus_expectations(&mut replica);

        // Executed once upon reaching the quorum
        replica.sender.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        replica.sender.expect_broadcast().never();
        let _ = replica.regency.try_force_change();
        let next_regency = replica.regency.next();

        let (replica_to_replica, task) = run_replica(replica);

        send_stops_to_reach_quorum(&fixture, &replica_to_replica, next_regency).await;
        // Correct leader, but wrong regency number.
        // Send 3 StopData messages to ensure that the malformed messages are not counted
        // towards the StopData quorum
        let wrong_regency = 0;
        for (i, addr) in
            fixture.replica_infos.addresses().iter().take(SYNCHRONIZATION_QUORUM).enumerate()
        {
            let signed_log = fixture.replica_signers[i].signed(DecisionLog::new()).unwrap();
            let stopdata = Synchronization::<MockProof>::StopData(wrong_regency, signed_log);
            replica_to_replica.send(serialize_message(stopdata, *addr)).await.unwrap();
        }
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_sent_to_the_wrong_leader() {
        const MY_ID: NodeId = 0;
        const EXPECTED_NEXT: NodeId = 1;
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(MY_ID);
        set_default_consensus_expectations(&mut replica);
        let my_addr = fixture.replica_infos.addr_by_id(MY_ID).unwrap();

        // Executed once upon reaching the quorum
        replica.sender.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        replica.sender.expect_broadcast().never();
        let _ = replica.regency.try_force_change();
        // Replica 1 is expected to be the new leader
        let next_regency = replica.regency.next();
        assert_eq!(next_regency, EXPECTED_NEXT);

        let (replica_to_replica, task) = run_replica(replica);

        send_stops_to_reach_quorum(&fixture, &replica_to_replica, next_regency).await;
        // Send StopData to the wrong leader
        let signed_log = fixture.replica_signers[0].signed(DecisionLog::new()).unwrap();
        let stopdata = Synchronization::<MockProof>::StopData(next_regency, signed_log);
        replica_to_replica.send(serialize_message(stopdata, my_addr)).await.unwrap();
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn advance_regency_after_receiving_2f_plus_1_stop_messages() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(0);
        set_default_consensus_expectations(&mut replica);
        let expected_leader_addr = fixture.replica_infos.addr_by_id(1).unwrap();

        replica.sender.expect_send().return_once(move |leader, msg| {
            assert_eq!(leader, expected_leader_addr);
            let msg = deserialize::<Synchronization<MockProof>>(&msg).expect("Wrong type");
            if let Synchronization::StopData(regency, _) = msg {
                let leader_id = common::select_leader(regency, REPLICA_ID_COUNT);
                assert_eq!(leader_id, 1, "Wrong proposed leader");
                log::info!("Regency change occurred");
            } else {
                panic!("Should not be reachable")
            }

            tokio::spawn(async { Ok(()) })
        });

        // Go straight to the synchronization phase
        let _ = replica.regency.try_force_change();
        let next_regency = replica.regency.next();

        let (replica_to_replica, task) = run_replica(replica);

        send_stops_to_reach_quorum(&fixture, &replica_to_replica, next_regency).await;
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stop_msg_if_duplicate() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(0);
        set_default_consensus_expectations(&mut replica);

        replica.sender.expect_send().never();

        // Go straight to the synchronization phase
        let _ = replica.regency.try_force_change();
        let next_reg = replica.regency.next();

        let (replica_to_replica, task) = run_replica(replica);

        // Send 3 Stop messages with the same replica as the source
        let addr = fixture.replica_infos.addr_by_id(1).unwrap();
        for _ in 0..REPLICA_ID_COUNT - 1 {
            let stop = Synchronization::<MockProof>::Stop(next_reg, HashMap::default());
            replica_to_replica.send(serialize_message(stop, addr)).await.unwrap();
        }
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn do_not_propose_while_synchronizing() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(0);
        set_default_consensus_expectations(&mut replica);

        replica.state.expect_is_command_valid().return_const(true);
        replica.sender.expect_broadcast().never();
        replica.consensus.expect_propose().never();

        // Go straight to the synchronization phase
        let _ = replica.regency.try_force_change();

        let (client_to_replica, task) = run_replica(replica);

        let request = Request::mock(fixture.client_id, 1);
        let request = fixture.client_signer.signed(request).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_addr)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_second_timeout_and_start_regency_change() {
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(10);
        const ASSERT_WAIT: Duration = Duration::from_millis(100);
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let config = fixture.base_config(0).request_timeout(REQUEST_TIMEOUT).build().unwrap();
        let mut replica = Fixture::create_replica_with_config(config);
        set_default_consensus_expectations(&mut replica);

        let client_id = fixture.client_id;
        replica.state.expect_is_command_valid().return_const(true);
        replica.consensus.expect_propose().return_once(|_, _, _| {});
        replica.sender.expect_broadcast().returning(move |_, msg| {
            if deserialize::<Forwarded>(&msg).is_ok() {
                log::info!("Broadcasting Forwarded");
            } else if let Ok(stop) = deserialize::<Synchronization<MockProof>>(&msg) {
                let Synchronization::Stop(regency, requests) = stop else {
                    panic!("Wrong Synchronization variant")
                };
                log::info!("Broadcasting Stop");
                assert_eq!(regency, 1, "Regency number mismatch");
                assert_eq!(requests.len(), 1, "Requests count mismatch");
                assert_eq!(requests.iter().last().unwrap().1.data().client(), &client_id);
            } else {
                panic!("Wrong message type")
            }
            vec![]
        });

        let (client_to_replica, task) = run_replica(replica);

        let request = Request::mock(client_id, 1);
        let request = fixture.client_signer.signed(request).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_addr)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn correctly_handle_forwarded_requests() {
        // Don't let the first timeout trigger
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const ASSERT_WAIT: Duration = Duration::from_millis(50);
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let config = fixture.base_config(0).request_timeout(REQUEST_TIMEOUT).build().unwrap();
        let mut replica = Fixture::create_replica_with_config(config);
        set_default_consensus_expectations(&mut replica);

        let client_id = fixture.client_id;
        replica.state.expect_is_command_valid().return_const(true);
        replica.consensus.expect_propose().return_once(move |_, batch, _| {
            let request_id = batch[0];
            assert_eq!(request_id, *Request::mock(client_id, 1).id());
        });

        let (replica_to_replica, task) = run_replica(replica);

        let req = Request::mock(client_id, 1);
        let req = fixture.client_signer.signed(req).unwrap();
        let forwarded = Forwarded(vec![req]);
        let source = fixture.replica_infos.addr_by_id(1).unwrap();
        replica_to_replica.send(serialize_message(forwarded, source)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_first_timeout() {
        // Wait just enough so as to trigger the first timeout, but not the second
        let assert_wait: Duration = DEFAULT_REQUEST_TIMEOUT + Duration::from_millis(10);
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(0);
        set_default_consensus_expectations(&mut replica);

        replica.state.expect_is_command_valid().return_const(true);
        replica.consensus.expect_propose().return_once(|_, _, _| {});
        replica.sender.expect_broadcast().return_once(|_, msg| {
            let _ = deserialize::<Forwarded>(&msg).expect("Wrong type");
            vec![]
        });

        let (client_to_replica, task) = run_replica(replica);

        let request = Request::mock(fixture.client_id, 1);
        let request = fixture.client_signer.signed(request).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_addr)).await.unwrap();
        assert_task_does_not_panic(task, assert_wait).await;
    }

    #[tokio::test]
    async fn discard_empty_batch() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        // Always select an empty batch
        let config = fixture
            .base_config(0)
            .request_timeout(DEFAULT_ASSERT_WAIT * 2)
            .fairness_predicate(Box::new(MockFair { max_per_batch: 0 }))
            .build()
            .unwrap();
        let mut replica = Fixture::create_replica_with_config(config);
        set_default_consensus_expectations(&mut replica);

        replica.state.expect_is_command_valid().return_const(true);
        replica.consensus.expect_propose().never();
        replica.sender.expect_broadcast().never();

        let (client_to_replica, task) = run_replica(replica);

        let request = Request::mock(fixture.client_id, 1);
        let request = fixture.client_signer.signed(request).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_addr)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn propose_correctly_selected_batch() {
        // Don't let the first timeout trigger
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const ASSERT_WAIT: Duration = Duration::from_millis(250);
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let config = fixture.base_config(0).request_timeout(REQUEST_TIMEOUT).build().unwrap();
        let mut replica = Fixture::create_replica_with_config(config);
        set_default_consensus_expectations(&mut replica);

        replica.state.expect_is_command_valid().return_const(true);
        let client_id = fixture.client_id;
        replica.consensus.expect_propose().return_once(move |instance, batch, _| {
            assert_ne!(batch, [] as [RequestId; 0]);
            assert_eq!(batch[0], *Request::mock(client_id, 1).id());
            assert_eq!(instance, 1);
        });

        let (client_to_replica, task) = run_replica(replica);

        let request = Request::mock(client_id, 1);
        let request = fixture.client_signer.signed(request).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_addr)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_request_with_seq_number_lower_than_expected() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(0);
        set_default_consensus_expectations(&mut replica);

        let seq = 1;
        let requests = [1, 2].map(|byte| Request::new(fixture.client_id, seq, vec![byte]));
        let first_request_id = *requests[0].id();

        // Expecting VP-Propose to only be called on the first request
        replica.consensus.expect_propose().return_once(move |_, batch, _| {
            assert_eq!(batch[0], first_request_id);
        });
        replica.state.expect_is_command_valid().return_const(true);
        replica.sender.expect_broadcast().return_once(|_, _| vec![]);

        for request in requests {
            replica.handle_request(fixture.client_signer.signed(request).unwrap());
        }

        let to_order = replica.requests.ids().copied().collect::<HashSet<_>>();
        assert!(to_order.len() == 1 && to_order.contains(&first_request_id));
    }

    #[tokio::test]
    async fn reject_client_message_if_it_is_not_a_request() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(0);
        set_default_consensus_expectations(&mut replica);

        // Expecting VP-Propose not to be called
        replica.consensus.expect_propose().never();
        let (client_to_replica, task) = run_replica(replica);

        let invalid = Vec::<u8>::new();
        client_to_replica.send(serialize_message(invalid, fixture.client_addr)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn add_all_buffered_requests_once_one_with_the_expected_seq_number_arrives() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = fixture.create_default_replica(0);
        set_default_consensus_expectations(&mut replica);
        replica.state.expect_is_command_valid().return_const(true);
        replica.consensus.expect_propose().returning(|_, _, _| {});

        let requests = [3, 2, 1].map(|seq| Request::mock(fixture.client_id, seq));
        let ids: HashSet<_> = requests.iter().map(|r| *r.id()).collect();
        for request in requests {
            replica.handle_request(fixture.client_signer.signed(request).unwrap());
        }

        assert_eq!(ids, replica.requests.ids().copied().collect::<HashSet<_>>());
    }

    #[tokio::test]
    async fn reject_request_with_a_seq_delta_higher_than_allowed() {
        const MAX_DELTA: Sequence = 3;
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = Fixture::create_replica_with_config(
            fixture.base_config(0).max_request_sequence_delta(MAX_DELTA).build().unwrap(),
        );
        set_default_consensus_expectations(&mut replica);
        replica.state.expect_is_command_valid().return_const(true);
        replica.consensus.expect_propose().returning(|_, _, _| {});

        let requests = [1, 3 + MAX_DELTA].map(|seq| Request::mock(fixture.client_id, seq));
        let expected_id = *requests[0].id();
        for request in requests {
            replica.handle_request(fixture.client_signer.signed(request).unwrap());
        }

        let to_order = replica.requests.ids().copied().collect::<HashSet<_>>();
        assert!(to_order.len() == 1 && to_order.contains(&expected_id));
    }

    #[tokio::test]
    async fn start_timers_for_all_newly_added_requests() {
        let fixture = Fixture::new(REPLICA_ID_COUNT);
        let mut replica = Fixture::create_replica_with_config(
            fixture.base_config(0).request_timeout(DEFAULT_ASSERT_WAIT / 2).build().unwrap(),
        );
        set_default_consensus_expectations(&mut replica);
        replica.state.expect_is_command_valid().return_const(true);
        replica.consensus.expect_propose().returning(|_, _, _| {});

        let requests = [2, 1].map(|seq| Request::mock(fixture.client_id, seq));
        let ids: HashSet<_> = requests.iter().map(|r| *r.id()).collect();
        for request in requests {
            replica.handle_request(fixture.client_signer.signed(request).unwrap());
        }

        let mut expired = HashSet::new();
        while let Ok(Some(timer)) =
            tokio::time::timeout(DEFAULT_ASSERT_WAIT, replica.timer.rx_timeout.recv()).await
        {
            expired.insert(*timer.id());
        }
        assert_eq!(expired, ids);
    }

    struct Fixture {
        replica_infos: Trusted,
        replica_signers: Vec<PrivateKey>,
        client_addr: SocketAddr,
        client_signer: PrivateKey,
        client_id: PublicKey,
    }

    impl Fixture {
        fn new(replica_count: usize) -> Self {
            let _ =
                env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

            let addresses: Vec<SocketAddr> = (0..replica_count)
                .map(|i| format!("127.0.0.1:{}", 5000 + i).parse().unwrap())
                .collect();
            let replica_keys: Vec<_> = (0..replica_count)
                .map(|_| generate_key_pair())
                .map(|p| derive_private_public_keys(&p))
                .collect();
            let client_keys = derive_private_public_keys(&generate_key_pair());

            let replica_infos =
                Trusted::new(addresses.into_iter().zip(replica_keys.iter().map(|k| k.1)).collect());
            let replica_signers: Vec<_> =
                replica_keys.iter().sorted_by_key(|k| k.1).map(|k| k.0.clone()).collect();

            Fixture {
                replica_infos,
                replica_signers,
                client_addr: "127.0.0.1:6000".parse().unwrap(),
                client_signer: client_keys.0,
                client_id: client_keys.1,
            }
        }

        fn create_default_replica(
            &self, id: NodeId,
        ) -> Replica<MockAuthenticator, MockState, MockSender, MockReceiver, MockVPConsensus>
        {
            let config = self.base_config(id).build().unwrap();
            Self::create_replica_with_config(config)
        }

        fn create_replica_with_config(
            config: ReplicaConfig<MockAuthenticator>,
        ) -> Replica<MockAuthenticator, MockState, MockSender, MockReceiver, MockVPConsensus>
        {
            Replica::new(
                MockVPConsensus::new(),
                config,
                MockState::new(),
                (MockSender::new(), MockReceiver::new()),
            )
        }

        fn base_config(&self, id: NodeId) -> ReplicaConfigBuilder<MockAuthenticator> {
            let client_info = vec![(self.client_addr, self.client_signer.public_key())];
            let mut auth = MockAuthenticator::new();
            auth.expect_clients().return_const(Trusted::new(client_info));
            auth.expect_replicas().return_const(self.replica_infos.clone());
            auth.expect_private_key().return_const(self.replica_signers[id].clone());

            ReplicaConfig::builder()
                .authenticator(Arc::new(auth))
                .request_timeout(DEFAULT_REQUEST_TIMEOUT)
                .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
                .fairness_predicate(Box::new(MockFair { max_per_batch: DEFAULT_FAIRNESS_BUF_SIZE }))
        }
    }

    fn set_default_consensus_expectations(
        replica: &mut Replica<
            MockAuthenticator,
            MockState,
            MockSender,
            MockReceiver,
            MockVPConsensus,
        >,
    ) {
        replica.consensus.expect_handle_message().return_const(None);
        replica.consensus.expect_verify_proof().returning(|_, p, _| {
            if matches!(p, MockProof::Valid) { Ok(()) } else { Err("Not valid".into()) }
        });
        replica.consensus.expect_is_deciding().return_const(false);
    }

    fn run_replica(
        mut replica: Replica<
            MockAuthenticator,
            MockState,
            MockSender,
            MockReceiver,
            MockVPConsensus,
        >,
    ) -> (mpsc::Sender<Message>, JoinHandle<()>) {
        (
            replica.receiver.configure_mock_recv(CHANNEL_SIZE),
            tokio::spawn(async move {
                replica.listen().await;
            }),
        )
    }

    fn serialize_message<T: Serialize>(kind: T, source: SocketAddr) -> Message {
        Message::new(Bytes::from(serialize(&kind).unwrap()), source)
    }

    /// Send enough Stop messages to reach the 2f+1 quorum
    async fn send_stops_to_reach_quorum(
        fixture: &Fixture, tx: &mpsc::Sender<Message>, regency: RegencyNumber,
    ) {
        for addr in fixture.replica_infos.addresses().iter().take(SYNCHRONIZATION_QUORUM) {
            let stop = Synchronization::<MockProof>::Stop(regency, HashMap::default());
            tx.send(serialize_message(stop, *addr)).await.unwrap();
        }
    }
}
