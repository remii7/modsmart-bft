//! Provides data structures and logic related to replica behavior across all phases of the
//! Mod-SMaRT algorithm.

pub mod config;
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

use std::mem;

use bytes::Bytes;
use network::{
    crypto::signing::{Signed, Verifier},
    p2p::peer::{PeerReceiver, PeerSender},
};
use serde_wrapper::{deserialize_no_log, serialize};

use crate::{
    common::{NodeAddr, NodeId},
    replica::{
        config::ReplicaConfig,
        context::ReplicaContext,
        logs::{DecisionLog, RequestLog, RequestsById},
        message::{Forwarded, Synchronization},
        regency::{Regency, RegencyError, StopQuorum, StopQuorumThreshold},
        timeout::TimeoutManager,
        vpconsensus::{Decision, DecisionProof, VPConsensus, VPConsensusFactory},
    },
    request::{Reply, Request, RequestId},
    state::State,
};

/// Derives a [`ReplicaContext`] from the given `Replica`.
macro_rules! ctx {
    ($self:ident) => {
        ReplicaContext::new(&$self.regency, &mut $self.requests, &$self.state)
    };
}

/// Checks if all proofs in the given log are valid. Doing this in a regular method would make the
/// borrow checker complain about `self` being borrowed multiple times.
macro_rules! are_log_proofs_valid {
    ($self:ident, $log:ident) => {
        $log.all(|(_, (d, p))| $self.consensus.verify_proof(d, p, &$self.config.replicas).is_ok())
    };
}

/// Models a Mod-SMaRt replica holding a [`State`] (the service), a VP-Consensus implementation and
/// a [`PeerSender`] - [`PeerReceiver`] pair for communicating with trusted clients and replicas.
/// After instantiating `Replica`, call [`Replica::listen`] from inside a new async task to start
/// listening to incoming messages from clients and replicas in the system.
pub struct Replica<S, PS, PR, C>
where
    S: State,
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    consensus: C,
    config: ReplicaConfig,
    state: S,
    sender: PS,
    receiver: PR,
    regency: Regency<C::Proof>,
    requests: RequestLog,
    timer: TimeoutManager,
    decision_log: DecisionLog<C::Proof>,
    pending_decisions: DecisionLog<C::Proof>,
}

impl<S, PS, PR, C> Replica<S, PS, PR, C>
where
    S: State,
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    /// Creates a new [`Replica`].
    ///
    /// For the system to work correctly, all replicas must be provided with identical sets of
    /// trusted replicas and clients via [`ReplicaConfig`] and identical [`VPConsensusFactory`] and
    /// [`State`] implementations.
    /// `ReplicaConfig` also needs to carry a valid private key, which must belong to the same pair
    /// as this replica's public key in the replica trusted set. This key will be used to sign
    /// specific messages for which the "external validity" property described in the paper needs
    /// to hold.
    pub fn new(
        consensus_factory: impl VPConsensusFactory<C>, config: ReplicaConfig, state: S,
        peer: (PS, PR),
    ) -> Self {
        let regency = Regency::new(config.id, config.replicas.addresses().len());
        let consensus = consensus_factory.create(
            config.replicas.clone(),
            config.clients.clone(),
            config.private_key.clone(),
        );
        let timer = TimeoutManager::new(config.timeout_buffer_size, config.request_timeout);
        let (sender, receiver) = peer;
        Self {
            consensus,
            config,
            state,
            sender,
            receiver,
            regency,
            requests: RequestLog::default(),
            timer,
            decision_log: DecisionLog::new(),
            pending_decisions: DecisionLog::new(),
        }
    }

    /// Listens to incoming messages from clients and other replicas.
    /// It is meant to run as an async task via [`tokio::spawn`].
    pub async fn listen(&mut self) {
        log::info!("Now listening");

        let bufsize = self.config.timeout_buffer_size;
        let mut first_timeouts = Vec::with_capacity(bufsize);
        let mut second_timeouts = Vec::with_capacity(bufsize);
        loop {
            tokio::select! {
                Some(buffered) = self.regency.recv_buffered() => {
                    for (replica, message) in buffered {
                        self.handle_synchronization_message(message, replica);
                    }
                },
                _ = self.timer.rx_first_timeout.recv_many(&mut first_timeouts, bufsize) => {
                    self.handle_first_timeouts(&mut first_timeouts);
                },
                _ = self.timer.rx_second_timeout.recv_many(&mut second_timeouts, bufsize) => {
                    self.handle_second_timeouts(&mut second_timeouts);
                },
                Some(msg) = self.receiver.rx().recv() => {
                    if let Ok(request) = deserialize_no_log::<Signed<Request>>(&msg.data) {
                        self.handle_request(request);
                        continue;
                    }

                    let Some(id) = self.config.replicas.id_by_cert(&msg.source) else {
                        continue;
                    };

                    if let Ok(sync) = deserialize_no_log::<Synchronization<C::Proof>>(&msg.data) {
                        self.handle_synchronization_message(sync, id);
                    } else if let Ok(cons) = deserialize_no_log::<C::Protocol>(&msg.data) {
                        self.handle_consensus_message(cons, id);
                    } else if let Ok(fwd) = deserialize_no_log::<Forwarded>(&msg.data) {
                        self.handle_forwarded(fwd, id);
                    }
                },
            }
        }
    }

    /// Implementation of `RequestReceived` from algorithm 2, line 20.
    fn handle_request(&mut self, request: Signed<Request>) {
        let request_id = *request.data().id();
        if let Err(e) = self.requests.try_add(request, &self.config.clients, &self.state) {
            log::debug!("{e}");
            return;
        }
        log::info!("Processing new request: {request_id:?}");
        if self.regency.is_changing() {
            log::debug!("VP-Propose delayed due to ongoing regency change");
        } else {
            self.timer.start_first(request_id);
            self.try_propose();
        }
    }

    /// Implementation of the event handler that may trigger VP-Propose from algorithm 2, line 3.
    fn try_propose(&mut self) {
        let no_requests = self.requests.to_order().is_empty();
        if no_requests || self.regency.is_changing() || self.consensus.is_deciding() {
            return;
        }

        let batch = (self.config.fairness_predicate)(self.requests.to_order());
        if batch.is_empty() {
            log::error!("Selected an empty batch while there are still pending requests");
            return;
        }
        log::info!("Proposing batch of {} request(s)", batch.len());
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
        self.timer.cancel_all(decision.value().iter().copied());

        for request_id in decision.value() {
            let Some(request) = self.requests.remove(request_id) else {
                log::error!("Decided request {request_id:?} not found in request log!");
                continue;
            };
            let Some(client_addr) = self.config.clients.addr(request.data().client()) else {
                log::error!("Unknown client ID in decision!");
                continue;
            };
            let result = self.state.execute(request.data().command());
            let reply = Reply::new(self.config.id, request.data().sequence(), result);
            if let Ok(reply) = serialize(&reply) {
                self.sender.send(client_addr, Bytes::from(reply));
            }
        }

        self.decision_log.insert((decision, proof));
        // Calling VP-Propose as there's no active consensus anymore and new requests may have
        // arrived in the meantime.
        self.try_propose();
    }

    /// Callback executed when the first timer associated with the given requests has elapsed.
    /// Forwards the given requests to all replicas and starts a second timer for each of them.
    fn handle_first_timeouts(&mut self, timeouts: &mut Vec<RequestId>) {
        if timeouts.is_empty() {
            log::warn!("Called first timeouts handler with no timeouts to process.");
            return;
        }
        let to_forward = self.requests.get_by_id(timeouts);
        let Ok(msg) = serialize(&Forwarded(to_forward)) else {
            return;
        };
        self.sender.broadcast(self.config.replicas.addresses(), Bytes::from(msg));
        for id in timeouts.iter() {
            self.timer.start_second(*id);
        }
        timeouts.clear();
    }

    /// Callback executed when the second timer associated with the given requests has elapsed.
    /// Triggers a leader change.
    fn handle_second_timeouts(&mut self, timeouts: &mut Vec<RequestId>) {
        if timeouts.is_empty() {
            log::warn!("Called second timeouts handler with no timeouts to process.");
            return;
        }
        let requests =
            timeouts.iter().map(|id| (*id, self.requests.to_order()[id].clone())).collect();
        timeouts.clear();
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
            self.sender.broadcast(self.config.replicas.addresses(), Bytes::from(stop_message));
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
    /// reached, this replica will build the M' set of requests and then send a StopData message.
    fn handle_stop(&mut self, stop: Synchronization<C::Proof>, sender: NodeId) {
        match self.regency.try_gather_stop(stop, sender) {
            Err(RegencyError::OutOfSync(expected, got)) => {
                log::debug!("Invalid Stop from r{sender}: expected regency {expected}, got {got}");
            }
            Err(RegencyError::UnexpectedVariant | _) | Ok((StopQuorum::NotReached, _)) => (),
            Ok((StopQuorum::Reached(threshold, tmp), event)) => {
                // TODO Extract into a function without borrowing self
                let m_prime: RequestsById = tmp
                    .iter()
                    .filter(|&r| {
                        let req_data = r.1.data();
                        let Some(key) = self.config.clients.public_key(req_data.client()) else {
                            return false;
                        };
                        key.verify(req_data, r.1.signature()).is_ok()
                            && req_data.sequence() > self.requests.last_sequence(req_data.client())
                    })
                    .map(|r| (*r.0, r.1.clone()))
                    .collect();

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
                    self.timer.start_first(request_id);
                }

                let key = &self.config.private_key;
                let reg = self.regency.current();
                let Ok(signed_log) = Signed::from_signer(self.decision_log.clone(), key) else {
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
    /// As soon as [`Regency::try_gather_stopdata`] signals that the StopData quorum has been
    /// reached, this replica will broadcast its Sync message to the others.
    fn handle_stopdata(&mut self, stopdata: Synchronization<C::Proof>, sender: NodeId) {
        let predicate = |l: &DecisionLog<C::Proof>| are_log_proofs_valid!(self, l);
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
            self.sender.broadcast(self.config.replicas.addresses(), Bytes::from(sync_msg));
        }
    }

    /// Processes a Sync message sent by the leader and ends the synchronization phase if the given
    /// message is valid.
    fn handle_sync(&mut self, sync: Synchronization<C::Proof>, sender: NodeId) {
        let predicate = |l: &DecisionLog<C::Proof>| are_log_proofs_valid!(self, l);
        let (mut largest_sync, _) = match self.regency.try_gather_sync(sync, sender, predicate) {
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

        let declog_highest_instance = self.decision_log.highest_instance();
        let largest =
            LargestLog::from(&mut largest_sync, &self.decision_log, &mut self.pending_decisions);
        let largest_next_instance = 1 + match &largest {
            LargestLog::Own => declog_highest_instance,
            LargestLog::Other(log) => log.highest_instance(),
        };
        // If the largest log happens to be `self.decision_log`, then there's no point in triggering
        // VP-Decide on its Decisions since all of them must have already been handled.
        if let LargestLog::Other(log) = largest {
            for (instance, decision) in mem::take(log).into() {
                if instance > declog_highest_instance {
                    self.handle_decision(decision);
                }
            }
        }
        self.pending_decisions = DecisionLog::new();

        log::info!("Ending synchronization");
        self.consensus.timeout(largest_next_instance, ctx!(self));
        self.try_propose();
    }

    /// Returns the address of the current leader.
    fn leader_addr(&self) -> NodeAddr {
        self.config.replicas.addr(self.regency.leader_id()).unwrap()
    }
}

/// Type of log selected at the end of a leader change.
enum LargestLog<'a, P: DecisionProof> {
    Own,
    Other(&'a mut DecisionLog<P>),
}

impl<'a, P: DecisionProof> LargestLog<'a, P> {
    fn from(
        largest_sync: &'a mut DecisionLog<P>, decision_log: &DecisionLog<P>,
        decided: &'a mut DecisionLog<P>,
    ) -> Self {
        if largest_sync.len() > decision_log.len() && largest_sync.len() > decided.len() {
            LargestLog::Other(largest_sync)
        } else if decided.len() > decision_log.len() {
            LargestLog::Other(decided)
        } else {
            LargestLog::Own
        }
    }
}

#[cfg(test)]
mod tests {
    use network::{
        crypto::{
            keygen::{derive_private_public_keys, generate_key_pair, self_signed_cert},
            signing::{CertificateDer, PrivateKey, PublicKey, Signed},
        },
        p2p::peer::*,
        trust::Trusted,
    };
    use rcgen::KeyPair;
    use serde::Serialize;
    use serde_wrapper::{deserialize, deserialize_no_log, serialize};
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };
    use tokio::{sync::mpsc, time::timeout};

    use crate::{
        common::{NodeAddr, NodeId, RegencyNumber},
        replica::{
            Replica, Synchronization,
            config::{ReplicaConfig, ReplicaConfigBuilder},
            logs::DecisionLog,
            message::Forwarded,
            vpconsensus::{
                Decision, MockVPConsensus, VPConsensusFactory,
                test::{MockProof, MockVPProtocol},
            },
        },
        request::{Reply, Request},
        state::MockState,
        tests::common::{
            HOSTNAME, MockReceiver, MockSender, assert_task_does_not_panic, mock_fair,
        },
    };

    const REPLICA_ID_COUNT: usize = 4;
    const CLIENT_ID: NodeId = 0;
    const CLIENT_ADDR: NodeAddr = NodeAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6000);

    const DEFAULT_ASSERT_WAIT: Duration = Duration::from_millis(200);
    const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(100);
    const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
    const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;

    const CHANNEL_SIZE: usize = 32;

    #[tokio::test]
    async fn reject_request_if_client_is_unknown() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(0, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Unknown client sends its request
        let unknown_client: NodeId = 10;
        let (priv_key, _) = derive_private_public_keys(&generate_key_pair());
        let req = Request::new(unknown_client, 1, vec![]);
        let req = Signed::from_signer(req, &priv_key).unwrap();
        client_to_replica.send(serialize_message(req, fixture.client_cert)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_forwarded_request_if_proof_is_invalid() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(0, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // A faulty replica signs the request, then wraps it in a FORWARDED message
        let (priv_key, _) = derive_private_public_keys(&generate_key_pair());
        let req = Request::new(CLIENT_ID, 1, vec![]);
        let req = Signed::from_signer(req, &priv_key).unwrap();
        let forwarded = Forwarded(vec![req]);
        let cert = fixture.replica_infos[1].2.clone();
        replica_to_replica.send(serialize_message(forwarded, cert)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn full_sync_phase() {
        const MY_ID: NodeId = 1;
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(MY_ID, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        // Executed once upon reaching the second Stop quorum and upon triggering VP-Decide
        fixture.replica.sender.expect_send().returning(|_, _| tokio::spawn(async { Ok(()) }));
        // Executed once upon reaching the StopData quorum
        fixture.replica.sender.expect_broadcast().return_once(|_, _| vec![]);
        let _ = fixture.replica.regency.try_force_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        let n = REPLICA_ID_COUNT - 1;
        for (_, _, cert) in &fixture.replica_infos[..n] {
            let stop = Synchronization::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        // Send 3 StopData messages to reach the n-f quorum
        for (i, (_, _, cert)) in fixture.replica_infos.iter().take(n).enumerate() {
            let log = Signed::from_signer(DecisionLog::new(), &fixture.replica_signers[i]).unwrap();
            let stopdata = Synchronization::<MockProof>::StopData(next_regency, log);
            replica_to_replica.send(serialize_message(stopdata, cert.clone())).await.unwrap();
        }

        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Valid));
        let signed_log = Signed::from_signer(log, &fixture.replica_signers[0]).unwrap();
        for (_, _, _) in fixture.replica_infos.iter().take(n) {
            let mut logs = HashMap::new();
            logs.insert(MY_ID, signed_log.clone());
            let sync = Synchronization::Sync(next_regency, logs);
            let leader_cert = fixture.replica_infos[MY_ID].2.clone();
            replica_to_replica.send(serialize_message(sync, leader_cert)).await.unwrap();
        }

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_sync_if_regency_num_is_wrong_or_logs_are_invalid() {
        const MY_ID: NodeId = 1;
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(MY_ID, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        // Expected to execute once upon reaching the Stop quorum.
        fixture.replica.sender.expect_send().return_once(|_, msg| {
            assert!(deserialize_no_log::<Reply>(&msg).is_err(), "Made it past the sync phase");
            tokio::spawn(async { Ok(()) })
        });
        // Executed once upon reaching the StopData quorum
        fixture.replica.sender.expect_broadcast().return_once(|_, _| vec![]);
        let _ = fixture.replica.regency.try_force_change();
        let next_regency = fixture.replica.regency.next();
        let send_sync = async |regency: RegencyNumber,
                               leader: CertificateDer<'static>,
                               log: Signed<DecisionLog<MockProof>>| {
            for (_, _, _) in fixture.replica_infos.iter().take(REPLICA_ID_COUNT - 1) {
                let mut logs = HashMap::new();
                logs.insert(MY_ID, log.clone());
                let sync = Synchronization::<MockProof>::Sync(regency, logs);
                replica_to_replica.send(serialize_message(sync, leader.clone())).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        let n = REPLICA_ID_COUNT - 1;
        for (_, _, cert) in fixture.replica_infos.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = Synchronization::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        // Send 3 StopData messages to reach the n-f quorum
        for (i, (_, _, cert)) in fixture.replica_infos.iter().take(n).enumerate() {
            let signed_log =
                Signed::from_signer(DecisionLog::new(), &fixture.replica_signers[i]).unwrap();
            let stopdata = Synchronization::<MockProof>::StopData(next_regency, signed_log);
            replica_to_replica.send(serialize_message(stopdata, cert.clone())).await.unwrap();
        }

        // Wrong leader
        let leader = fixture.replica_infos[0].2.clone();
        let signed_log =
            Signed::from_signer(DecisionLog::new(), &fixture.replica_signers[0]).unwrap();
        send_sync(next_regency, leader, signed_log).await;
        // Wrong regency number
        let wrong_reg = 0;
        let signed_log =
            Signed::from_signer(DecisionLog::new(), &fixture.replica_signers[MY_ID]).unwrap();
        send_sync(wrong_reg, fixture.replica_infos[MY_ID].2.clone(), signed_log.clone()).await;
        // Malformed log with a missing sequence number
        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Valid));
        log.insert((Decision::new(vec![], 3), MockProof::Valid));
        send_sync(next_regency, fixture.replica_infos[MY_ID].2.clone(), signed_log).await;

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_log_is_invalid() {
        // Proper leader
        const MY_ID: NodeId = 1;
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(MY_ID, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        // Executed once upon reaching the quorum
        fixture.replica.sender.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        fixture.replica.sender.expect_broadcast().never();
        let _ = fixture.replica.regency.try_force_change();
        let next_regency = fixture.replica.regency.next();
        let send_stopdata = async |log: DecisionLog<MockProof>| {
            // Send 3 StopData messages to ensure that the malformed logs are not counted
            // towards the StopData quorum
            for (i, (_, _, cert)) in
                fixture.replica_infos.iter().take(REPLICA_ID_COUNT - 1).enumerate()
            {
                let signed_log =
                    Signed::from_signer(log.clone(), &fixture.replica_signers[i]).unwrap();
                let stopdata = Synchronization::<MockProof>::StopData(next_regency, signed_log);
                replica_to_replica.send(serialize_message(stopdata, cert.clone())).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (_, _, cert) in fixture.replica_infos.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = Synchronization::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        // Send 3 logs missing a consensus instance
        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Valid));
        log.insert((Decision::new(vec![], 3), MockProof::Valid));
        send_stopdata(log).await;
        // Send 3 logs containing a decision whose proof is invalid
        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Invalid));
        send_stopdata(log).await;

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_regency_number_is_wrong() {
        // Proper leader
        const MY_ID: NodeId = 1;
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(MY_ID, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        // Executed once upon reaching the quorum
        fixture.replica.sender.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        fixture.replica.sender.expect_broadcast().never();
        let _ = fixture.replica.regency.try_force_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (_, _, cert) in fixture.replica_infos.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = Synchronization::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        // Correct leader, but wrong regency number.
        // Send 3 StopData messages to ensure that the malformed messages are not counted
        // towards the StopData quorum
        let n = REPLICA_ID_COUNT - 1;
        let wrong_regency = 0;
        for (i, (_, _, cert)) in fixture.replica_infos.iter().take(n).enumerate() {
            let signed_log =
                Signed::from_signer(DecisionLog::new(), &fixture.replica_signers[i]).unwrap();
            let stopdata = Synchronization::<MockProof>::StopData(wrong_regency, signed_log);
            replica_to_replica.send(serialize_message(stopdata, cert.clone())).await.unwrap();
        }
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_sent_to_the_wrong_leader() {
        const MY_ID: NodeId = 0;
        const EXPECTED_NEXT: NodeId = 1;
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(MY_ID, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();
        let my_cert = fixture.replica_infos[MY_ID].2.clone();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        // Executed once upon reaching the quorum
        fixture.replica.sender.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        fixture.replica.sender.expect_broadcast().never();
        let _ = fixture.replica.regency.try_force_change();
        // Replica 1 is expected to be the new leader
        let next_regency = fixture.replica.regency.next();
        assert_eq!(next_regency, EXPECTED_NEXT);

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        let n = REPLICA_ID_COUNT - 1;
        for (_, _, cert) in fixture.replica_infos.iter().take(n) {
            let stop = Synchronization::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        // Send StopData to the wrong leader
        let signed_log =
            Signed::from_signer(DecisionLog::new(), &fixture.replica_signers[0]).unwrap();
        let stopdata = Synchronization::<MockProof>::StopData(next_regency, signed_log);
        replica_to_replica.send(serialize_message(stopdata, my_cert)).await.unwrap();
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn advance_regency_after_receiving_2f_plus_1_stop_messages() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(0, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();
        let expected_leader_addr = fixture.replica_infos[1].0;

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.sender.expect_send().return_once(move |leader, msg| {
            assert_eq!(leader, expected_leader_addr);
            let msg = deserialize::<Synchronization<MockProof>>(&msg).expect("Wrong type");
            if let Synchronization::StopData(leader_idx, _) = msg {
                assert_eq!(leader_idx, 1, "Wrong proposed leader");
                log::info!("Regency change occurred");
            } else {
                panic!("Should not be reachable")
            }

            tokio::spawn(async { Ok(()) })
        });

        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.try_force_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        let n = REPLICA_ID_COUNT - 1;
        for (_, _, cert) in fixture.replica_infos.iter().take(n) {
            let stop = Synchronization::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stop_msg_if_duplicate() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(0, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.sender.expect_send().never();

        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.try_force_change();
        let next_reg = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages with the same replica as the source
        let cert = fixture.replica_infos[1].2.clone();
        for _ in 0..REPLICA_ID_COUNT - 1 {
            let stop = Synchronization::<MockProof>::Stop(next_reg, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn do_not_propose_while_synchronizing() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(0, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.state.expect_is_command_valid().return_const(true);
        fixture.replica.sender.expect_broadcast().never();
        fixture.replica.consensus.expect_propose().never();

        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.try_force_change();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = Signed::from_signer(request, &fixture.client_signer).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_cert)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_second_timeout_and_start_regency_change() {
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(10);
        const ASSERT_WAIT: Duration = Duration::from_millis(100);
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .private_key(private_key)
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .trusted_replicas(Trusted::new(vec![]))
            .trusted_clients(Trusted::new(vec![]))
            .build()
            .unwrap();
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.state.expect_is_command_valid().return_const(true);
        fixture.replica.consensus.expect_propose().return_once(|_, _, _| {});
        fixture.replica.sender.expect_broadcast().returning(|_, msg| {
            if deserialize_no_log::<Forwarded>(&msg).is_ok() {
                log::info!("Broadcasting Forwarded");
            } else if let Ok(stop) = deserialize_no_log::<Synchronization<MockProof>>(&msg) {
                if let Synchronization::Stop(regency, requests) = stop {
                    log::info!("Broadcasting Stop");
                    assert_eq!(regency, 1, "Regency number mismatch");
                    assert_eq!(requests.len(), 1, "Requests count mismatch");
                    assert_eq!(requests.iter().last().unwrap().1.data().client(), CLIENT_ID);
                } else {
                    panic!("Wrong variant")
                }
            } else {
                panic!("Wrong type")
            }
            vec![]
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = Signed::from_signer(request, &fixture.client_signer).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_cert)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn correctly_handle_forwarded_requests() {
        // Don't let the first timeout trigger
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const ASSERT_WAIT: Duration = Duration::from_millis(50);
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .private_key(private_key)
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .trusted_replicas(Trusted::new(vec![]))
            .trusted_clients(Trusted::new(vec![]))
            .build()
            .unwrap();
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.state.expect_is_command_valid().return_const(true);
        fixture.replica.consensus.expect_propose().return_once(move |_, batch, _| {
            let request_id = batch[0];
            log::info!("VP-Propose on request with seq {}", request_id.1);
            assert_eq!(request_id, (CLIENT_ID, 1));
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let req = Request::new(CLIENT_ID, 1, vec![]);
        let req = Signed::from_signer(req, &fixture.client_signer).unwrap();
        let forwarded = Forwarded(vec![req]);
        let source = fixture.replica_infos[1].2.clone();
        replica_to_replica.send(serialize_message(forwarded, source)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_first_timeout() {
        // Wait just enough so as to trigger the first timeout, but not the second
        let assert_wait: Duration = DEFAULT_REQUEST_TIMEOUT + Duration::from_millis(10);
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(0, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.state.expect_is_command_valid().return_const(true);
        fixture.replica.consensus.expect_propose().return_once(|_, _, _| {});
        fixture.replica.sender.expect_broadcast().return_once(|_, msg| {
            let forwarded = deserialize::<Forwarded>(&msg).expect("Wrong type");
            assert!(matches!(forwarded, Forwarded(_)), "Wrong variant");
            vec![]
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = Signed::from_signer(request, &fixture.client_signer).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_cert)).await.unwrap();
        assert_task_does_not_panic(task, assert_wait).await;
    }

    #[tokio::test]
    async fn full_normal_phase() {
        // Simulate a counter app that is sent value 0 and is expected to reply with 1
        const START_VALUE: u32 = 0;
        const EXPECTED_ANSWER: u32 = START_VALUE + 1;
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .private_key(private_key)
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .trusted_replicas(Trusted::new(vec![]))
            .trusted_clients(Trusted::new(vec![]))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, config, public_key);
        let (net_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.state.expect_is_command_valid().return_const(true);

        let mut seq = mockall::Sequence::new();

        let net_to_replica_ = net_to_replica.clone();
        let own_cert = fixture.replica_infos[0].2.clone();
        fixture.replica.consensus.expect_is_deciding().in_sequence(&mut seq).return_const(false);
        fixture.replica.consensus.expect_propose().in_sequence(&mut seq).return_once(
            move |_, batch, _| {
                log::info!("Replica proposes batch to VP-Consensus");
                let proto = MockVPProtocol(batch);
                tokio::spawn(async move {
                    let _ = net_to_replica_.send(serialize_message(&proto, own_cert)).await;
                });
            },
        );
        fixture.replica.consensus.expect_handle_message().in_sequence(&mut seq).return_once(
            move |_, batch, _| {
                log::info!("VP-Consensus sends its decision to the Replica");
                Some((Decision::new(batch.0, 1), MockProof::Valid))
            },
        );
        fixture.replica.consensus.expect_verify_proof().in_sequence(&mut seq).returning(|_, p| {
            if matches!(p, MockProof::Valid) { Ok(()) } else { Err("Not valid".into()) }
        });
        fixture.replica.state.expect_execute().in_sequence(&mut seq).return_once(|n| {
            log::info!("Replica executes the command");
            let number = deserialize::<u32>(n).unwrap();
            serialize(&(number + 1)).unwrap()
        });
        let (tx_answer, mut rx_answer) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.sender.expect_send().in_sequence(&mut seq).return_once(move |_, msg| {
            log::info!("Client receives a reply from the replica");
            let reply = deserialize::<Reply>(&msg).unwrap();
            let res = deserialize::<u32>(&reply.into_result()).unwrap();
            tokio::spawn(async move {
                let _ = tx_answer.send(res).await;
                Ok(())
            })
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let n = serialize(&START_VALUE).unwrap();
        let request = Request::new(CLIENT_ID, 1, n);
        let request = Signed::from_signer(request, &fixture.client_signer).unwrap();
        net_to_replica.send(serialize_message(request, fixture.client_cert)).await.unwrap();
        tokio::task::yield_now().await;

        let answer = timeout(REQUEST_TIMEOUT, rx_answer.recv()).await;
        let answer = answer.expect("Timeout while waiting for the answer").expect("Channel error");
        assert_eq!(answer, EXPECTED_ANSWER);
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn discard_empty_batch() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        // max_batch = 0
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .private_key(private_key)
            .fairness_predicate(mock_fair(0))
            .trusted_replicas(Trusted::new(vec![]))
            .trusted_clients(Trusted::new(vec![]))
            .build()
            .unwrap();
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.state.expect_is_command_valid().return_const(true);
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = Signed::from_signer(request, &fixture.client_signer).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_cert)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn propose_correctly_selected_batch() {
        // Don't let the first timeout trigger
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const ASSERT_WAIT: Duration = Duration::from_millis(250);
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .private_key(private_key)
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .trusted_replicas(Trusted::new(vec![]))
            .trusted_clients(Trusted::new(vec![]))
            .build()
            .unwrap();
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.state.expect_is_command_valid().return_const(true);
        fixture.replica.consensus.expect_propose().return_once(|instance, batch, _| {
            assert!(!batch.is_empty());
            assert_eq!(batch[0], (CLIENT_ID, 1));
            assert_eq!(instance, 1);
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = Signed::from_signer(request, &fixture.client_signer).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_cert)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_request_with_unexpected_seq_number() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(0, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        // Expecting VP-Propose not to be called
        fixture.replica.consensus.expect_propose().never();
        fixture.replica.state.expect_is_command_valid().return_const(true);

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let wrong_seq = 10;
        let request = Request::new(CLIENT_ID, wrong_seq, vec![]);
        let request = Signed::from_signer(request, &fixture.client_signer).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_cert)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_client_message_if_it_is_not_a_request() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = default_config(0, private_key);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        // Expecting VP-Propose not to be called
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let invalid = Vec::<u8>::new();
        client_to_replica.send(serialize_message(invalid, fixture.client_cert)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    struct Fixture {
        replica: Replica<MockState, MockSender, MockReceiver, MockVPConsensus>,
        replica_infos: Vec<(NodeAddr, PublicKey, CertificateDer<'static>)>,
        replica_signers: Vec<PrivateKey>,
        client_cert: CertificateDer<'static>,
        client_signer: PrivateKey,
    }

    impl Fixture {
        fn new(replica_count: usize, mut config: ReplicaConfig, public_key: PublicKey) -> Self {
            let _ =
                env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

            let keypairs: Vec<_> = (0..replica_count).map(|_| generate_key_pair()).collect();
            let mut keys = generate_private_public_keys(&keypairs);
            let certs = generate_certs(&keypairs);
            keys[config.id] = (config.private_key.clone(), public_key);
            let replica_infos: Vec<_> = (0..replica_count)
                .map(|i| {
                    (
                        format!("127.0.0.1:{}", 5000 + i).parse().unwrap(),
                        keys[i].1,
                        certs[i].clone(),
                    )
                })
                .collect();
            let client_keypair = [generate_key_pair()];
            let client_keys = generate_private_public_keys(&client_keypair).remove(0);
            let client_cert = self_signed_cert(&client_keypair[0], HOSTNAME);

            let trusted_replicas = Trusted::new(replica_infos.clone());
            let client_info = vec![(CLIENT_ADDR, client_keys.1, client_cert.clone())];
            config.replicas = trusted_replicas;
            config.clients = Trusted::new(client_info);

            Fixture {
                replica: Replica::new(
                    MockConsensusFactory {},
                    config,
                    MockState::new(),
                    (MockSender::new(), MockReceiver::new()),
                ),
                replica_infos,
                replica_signers: keys.into_iter().map(|k| k.0).collect(),
                client_cert,
                client_signer: client_keys.0,
            }
        }

        fn with_default_consensus(mut self) -> Self {
            self.replica.consensus.expect_handle_message().return_const(None);
            self.replica.consensus.expect_verify_proof().returning(|_, p| {
                if matches!(p, MockProof::Valid) { Ok(()) } else { Err("Not valid".into()) }
            });
            self.replica.consensus.expect_is_deciding().return_const(false);
            self
        }
    }

    struct MockConsensusFactory {}

    impl VPConsensusFactory<MockVPConsensus> for MockConsensusFactory {
        fn create(self, _: Trusted, _: Trusted, _: PrivateKey) -> MockVPConsensus {
            MockVPConsensus::new()
        }
    }

    fn default_config(id: NodeId, key: PrivateKey) -> ReplicaConfig {
        ReplicaConfigBuilder::new()
            .id(id)
            .private_key(key)
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            // Will be overwritten in FixtureReplica's constructor
            .trusted_replicas(Trusted::new(vec![]))
            .trusted_clients(Trusted::new(vec![]))
            .build()
            .unwrap()
    }

    fn serialize_message<T: Serialize>(kind: T, source: CertificateDer<'static>) -> Message {
        Message::new(serialize(&kind).unwrap(), source)
    }

    fn generate_private_public_keys(keypairs: &[KeyPair]) -> Vec<(PrivateKey, PublicKey)> {
        keypairs.iter().map(derive_private_public_keys).collect()
    }

    fn generate_certs(keypairs: &[KeyPair]) -> Vec<CertificateDer<'static>> {
        keypairs.iter().map(|p| self_signed_cert(p, HOSTNAME)).collect()
    }
}
