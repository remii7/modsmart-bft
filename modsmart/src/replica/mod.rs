//! Provides data structures and logic related to replica behavior across all phases of the
//! Mod-SMaRT algorithm.

pub mod config;
pub mod logs;
pub mod regency;
pub mod vpconsensus;

mod timeout;

use std::{collections::HashMap, error::Error, mem};

use network::{
    crypto::signing::{Signed, Verifier},
    p2p::peer::{PeerReceiver, PeerSender},
    trust::Trusted,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_wrapper::{deserialize_no_log, serialize};

use crate::{
    common::{ConsensusInstance, NodeAddr, NodeId, RegencyNumber},
    replica::{
        config::ReplicaConfig,
        logs::{DecisionLog, RequestLog, RequestsById},
        regency::{Regency, StopDataError, StopError, StopQuorum, StopQuorumThreshold, SyncError},
        timeout::TimeoutManager,
        vpconsensus::{Decision, DecisionProof, ReplicaContext, VPConsensus},
    },
    request::{Reply, Request, RequestId},
    state::State,
};

/// Types of Mod-SMaRt messages sent among replicas as per the paper.
#[derive(Clone, Serialize, Deserialize)]
#[serde(bound = "TDecisionProof: DeserializeOwned")]
enum ReplicaMessage<TDecisionProof: DecisionProof> {
    Forwarded(Vec<Signed<Request>>),
    Stop(RegencyNumber, RequestsById),
    StopData(RegencyNumber, DecisionLog<TDecisionProof>),
    Sync(RegencyNumber, HashMap<NodeId, DecisionLog<TDecisionProof>>),
}

/// Models a Mod-SMaRt replica holding a [`State`] (the service), a VP-Consensus implementation and
/// a [`PeerSender`] - [`PeerReceiver`] pair for communicating with trusted clients and replicas.
pub struct Replica<S, PS, PR, C>
where
    S: State,
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    replicas: Trusted,
    clients: Trusted,
    consensus: C,
    config: ReplicaConfig,
    state: S,
    sender: PS,
    receiver: PR,
    regency: Regency<C::Proof>,
    requests: RequestLog,
    timer: TimeoutManager,
    decision_log: DecisionLog<C::Proof>,
    // TODO Move to Regency
    decided: DecisionLog<C::Proof>,
    current_instance: Option<ConsensusInstance>, // currentCons
}

impl<S, PS, PR, C> Replica<S, PS, PR, C>
where
    S: State,
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    /// Creates a new [`Replica`].
    pub fn new(
        replicas: Trusted, clients: Trusted, consensus: C, config: ReplicaConfig, state: S,
        peer: (PS, PR),
    ) -> Self {
        let regency = Regency::new(config.id, replicas.addresses().len());
        let timer = TimeoutManager::new(config.timeout_buffer_size, config.request_timeout);
        let (sender, receiver) = peer;
        Self {
            replicas,
            clients,
            config,
            consensus,
            state,
            sender,
            receiver,
            regency,
            requests: RequestLog::default(),
            timer,
            decision_log: DecisionLog::new(),
            decided: DecisionLog::new(),
            current_instance: None,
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
                Some(msg) = self.receiver.rx().recv() => {
                    if let Ok(from_cons) = deserialize_no_log::<Signed<C::Protocol>>(&msg.data) {
                        let Some(id) = self.replicas.id_by_cert(&msg.source) else {
                            continue;
                        };
                        self.handle_consensus_message(from_cons, id);
                    }
                    if let Ok(from_repl) =
                        deserialize_no_log::<ReplicaMessage<C::Proof>>(&msg.data)
                    {
                        let Some(id) = self.replicas.id_by_cert(&msg.source) else {
                            continue;
                        };
                        self.handle_replica_message(from_repl, id);
                    } else if let Ok(request) = deserialize_no_log::<Signed<Request>>(&msg.data) {
                        self.handle_request(request);
                    }
                },
                _ = self.timer.rx_first_timeout.recv_many(&mut first_timeouts, bufsize) => {
                    self.handle_first_timeouts(&mut first_timeouts);
                },
                _ = self.timer.rx_second_timeout.recv_many(&mut second_timeouts, bufsize) => {
                    self.handle_second_timeouts(&mut second_timeouts);
                },
            }
        }
    }

    /// Forwards a consensus protocol message to the VP-Consensus module and optionally handles
    /// any consensus decisions that might have been reached.
    fn handle_consensus_message(&mut self, message: Signed<C::Protocol>, from: NodeId) {
        if let Some(decisions) = self.consensus.handle_message(
            from,
            message,
            ReplicaContext::new(&self.regency, &mut self.requests, &self.state),
        ) {
            for (decision, proof) in decisions {
                if let Err(e) = self.consensus.verify_proof(&proof) {
                    log::warn!("{e}");
                } else {
                    self.handle_decision((decision, proof));
                }
            }
        }
    }

    /// Implementation of `RequestReceived` from algorithm 2, line 20.
    fn handle_request(&mut self, request: Signed<Request>) {
        let request_id = *request.data().id();
        if let Err(e) = self.try_add_request(request) {
            log::debug!("{e}");
            return;
        }
        log::info!("Processing new request: {request_id:?}");
        if self.regency.changing() {
            log::debug!("VP-Propose delayed due to ongoing regency change");
        } else {
            self.timer.start_first(request_id);
            self.try_propose();
        }
    }

    fn try_add_request(
        &mut self, request: Signed<Request>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let client = request.data().client();
        let Some(client_pub_key) = self.clients.public_key(client) else {
            return Err(format!("Unknown client (c{client})").into());
        };
        if let Err(e) = client_pub_key.verify(request.data(), request.signature()) {
            return Err(format!("Invalid proof for request {:?}: {e}", request.data().id()).into());
        }
        self.requests.try_add(request)
    }

    /// Implementation of the event handler that may trigger VP-Propose from algorithm 2, line 3.
    fn try_propose(&mut self) {
        let is_to_order_empty = self.requests.to_order().is_empty();
        if is_to_order_empty || self.regency.changing() || self.current_instance.is_some() {
            return;
        }

        let batch = (self.config.fairness_predicate)(self.requests.to_order());
        if batch.is_empty() {
            log::error!("Selected an empty batch while there are still pending requests");
            return;
        }
        log::info!("Proposing batch of {} request(s)", batch.len());
        let instance = self.decision_log.highest_instance() + 1;
        self.current_instance = Some(instance);
        self.consensus.propose(
            instance,
            batch,
            ReplicaContext::new(&self.regency, &mut self.requests, &self.state),
        );
    }

    /// Implementation of the VP-Decide handler from algorithm 2, line 7.
    fn handle_decision(&mut self, entry: (Decision, C::Proof)) {
        if self.regency.changing() {
            self.decided.insert(entry);
            return;
        }
        let (decision, proof) = entry;
        match self.current_instance {
            Some(i) if i == *decision.instance() => self.current_instance = None,
            _ => (),
        }
        self.timer.cancel_all(decision.value().iter().copied());

        for request_id in decision.value() {
            let Some(request) = self.requests.remove(request_id) else {
                log::error!("Decided request {request_id:?} not found in request log!");
                continue;
            };
            let result = self.state.execute(request.data().command());
            let reply = Reply::new(self.config.id, request.data().sequence(), result);
            let Ok(reply) = Signed::from_signer(reply, &self.config.private_key) else {
                log::error!("Failed to sign reply to request {:?}!", request.data().id());
                continue;
            };
            if let Ok(reply) = serialize(&reply) {
                self.sender.send(self.clients.addr(request.data().client()).unwrap(), reply);
            }
        }

        self.decision_log.insert((decision, proof));
        // Calling VP-Propose as 'current_instance' may have changed
        self.try_propose();
    }

    fn handle_first_timeouts(&mut self, timeouts: &mut Vec<RequestId>) {
        if timeouts.is_empty() {
            log::warn!("Called first timeouts handler with no timeouts to process.");
            return;
        }
        let to_forward = timeouts.iter().map(|id| self.requests.to_order()[id].clone()).collect();
        let Ok(msg) = serialize(&ReplicaMessage::<C::Proof>::Forwarded(to_forward)) else {
            return;
        };
        self.sender.broadcast(self.replicas.addresses(), &msg);
        for id in timeouts.iter() {
            self.timer.start_second(*id);
        }
        timeouts.clear();
    }

    fn handle_second_timeouts(&mut self, timeouts: &mut Vec<RequestId>) {
        if timeouts.is_empty() {
            log::warn!("Called second timeouts handler with no timeouts to process.");
            return;
        }
        let requests =
            timeouts.iter().map(|id| (*id, self.requests.to_order()[id].clone())).collect();
        timeouts.clear();
        self.start_regency_change(&requests);
    }

    /// Implementation of `StartRegencyChange` from algorithm 3, line 5.
    fn start_regency_change(&mut self, timed_out: &RequestsById) {
        if self.regency.start_change().is_err() {
            return;
        }
        self.timer.cancel_all(self.requests.ids());
        let stop_message = ReplicaMessage::<C::Proof>::Stop(self.regency.next(), timed_out.clone());
        if let Ok(stop_message) = serialize(&stop_message) {
            self.sender.broadcast(self.replicas.addresses(), &stop_message);
        }
    }

    /// Handles messages exchanged among replicas in algorithms 2 and 3.
    fn handle_replica_message(&mut self, msg: ReplicaMessage<C::Proof>, sender: NodeId) {
        match msg {
            ReplicaMessage::Forwarded(requests) => {
                log::debug!("{} request(s) forwarded by r{}", requests.len(), sender);
                for request in requests {
                    self.handle_request(request);
                }
            }
            ReplicaMessage::Stop(regency, requests) => {
                self.handle_stop(regency, requests, sender);
            }
            ReplicaMessage::StopData(regency, log) => {
                self.handle_stopdata(regency, log, sender);
            }
            ReplicaMessage::Sync(regency, logs) => {
                self.handle_sync(regency, logs, sender);
            }
        }
    }

    fn handle_stop(&mut self, reg: RegencyNumber, requests: RequestsById, sender: NodeId) {
        match self.regency.try_add_stop_vote(reg, sender, requests) {
            Err(StopError::OutOfSync(expected)) => {
                log::warn!("Invalid Stop from r{sender}: got regency {reg}, expected {expected}");
            }
            Ok(StopQuorum::NotReached) => (),
            Ok(StopQuorum::Reached(threshold, tmp)) => {
                // TODO Extract into a function without borrowing self
                let m_prime = tmp
                    .iter()
                    .filter(|&r| {
                        let req_data = r.1.data();
                        let Some(key) = self.clients.public_key(req_data.client()) else {
                            return false;
                        };
                        key.verify(req_data, r.1.signature()).is_ok()
                            && req_data.sequence() > self.requests.last_sequence(&req_data.client())
                    })
                    .map(|r| (*r.0, r.1.clone()))
                    .collect();

                self.start_regency_change(&m_prime);

                self.requests.extend(m_prime);
                if matches!(threshold, StopQuorumThreshold::GreaterThanF) {
                    return;
                }
                log::info!("New leader: r{}", self.regency.leader_id());
                for request_id in self.requests.to_order().keys() {
                    self.timer.start_first(*request_id);
                }
                let stopdata = ReplicaMessage::StopData(reg, self.decision_log.clone());
                if let Ok(stopdata) = serialize(&stopdata) {
                    self.sender.send(self.leader_addr(), stopdata);
                }
            }
        }
    }

    fn handle_stopdata(
        &mut self, regency: RegencyNumber, log: DecisionLog<C::Proof>, sender: NodeId,
    ) {
        let predicate = |p: &C::Proof| self.consensus.verify_proof(p).is_ok();
        let sync = match self.regency.try_add_stopdata_log(regency, log, sender, predicate) {
            Err(StopDataError::OutOfSync) => {
                log::warn!("Invalid StopData from r{sender}: regency {regency} is not current");
                return;
            }
            Err(StopDataError::WrongLeader) => {
                log::warn!(
                    "Invalid StopData from r{sender}: current leader is r{}",
                    self.regency.leader_id()
                );
                return;
            }
            Err(StopDataError::InvalidLog) => {
                log::warn!("Invalid StopData from r{sender}: log is not valid");
                return;
            }
            Ok(None) => return,
            Ok(Some(res)) => res,
        };
        if let Ok(sync_msg) = serialize(&ReplicaMessage::Sync(regency, sync)) {
            self.sender.broadcast(self.replicas.addresses(), &sync_msg);
        }
    }

    fn handle_sync(
        &mut self, regency: RegencyNumber, logs: HashMap<NodeId, DecisionLog<C::Proof>>,
        sender: NodeId,
    ) {
        let leader = self.regency.leader_id();
        if sender != leader {
            log::warn!("Invalid Sync from r{sender}: r{leader} is the current leader");
            return;
        }
        let predicate = |p: &C::Proof| self.consensus.verify_proof(p).is_ok();
        let mut largest_sync = match self.regency.check_sync_logs(regency, logs, predicate) {
            Err(SyncError::OutOfSync) => {
                log::warn!("Invalid Sync from r{sender}: regency {regency} does not need syncing");
                return;
            }
            Ok(None) => return,
            Ok(Some(res)) => res,
        };

        let declog_highest_instance = self.decision_log.highest_instance();
        let largest = LargestLog::from(&mut largest_sync, &self.decision_log, &mut self.decided);
        let largest_next_instance = 1 + match &largest {
            LargestLog::Own => declog_highest_instance,
            LargestLog::Other(log) => log.highest_instance(),
        };

        let _ = self.regency.end_change();

        // If the largest log happens to be `self.decision_log`, then there's no point in triggering
        // VP-Decide on its Decisions since all of them must have already been handled.
        if let LargestLog::Other(log) = largest {
            for (instance, decision) in mem::take(log).into() {
                if instance > declog_highest_instance {
                    self.handle_decision(decision);
                }
            }
        }
        self.decided = DecisionLog::new();

        match self.current_instance {
            Some(i) if i == largest_next_instance => self
                .consensus
                .timeout(i, ReplicaContext::new(&self.regency, &mut self.requests, &self.state)),
            _ => self.current_instance = None,
        }

        log::info!("Ending synchronization phase");
        self.try_propose();
    }

    fn leader_addr(&self) -> NodeAddr {
        self.replicas.addr(self.regency.leader_id()).unwrap()
    }
}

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
            Replica, ReplicaMessage,
            config::{ReplicaConfig, ReplicaConfigBuilder},
            logs::DecisionLog,
            vpconsensus::{
                Decision, MockVPConsensus,
                test::{MockProof, MockVPProtocol},
            },
        },
        request::{Reply, Request},
        state::MockState,
        tests::common::{
            HOSTNAME, MockReceiver, MockSender, assert_task_does_not_panic, mock_fair,
            signed_request,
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
        let req = signed_request(req, &priv_key).unwrap();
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
        let req = signed_request(req, &priv_key).unwrap();
        let forwarded = ReplicaMessage::<MockProof>::Forwarded(vec![req]);
        let cert = fixture.replicas_info[1].2.clone();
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
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (_, _, cert) in &fixture.replicas_info[..REPLICA_ID_COUNT - 1] {
            let stop = ReplicaMessage::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        // Send 3 StopData messages to reach the n-f quorum
        for (_, _, cert) in &fixture.replicas_info[..REPLICA_ID_COUNT - 1] {
            let stopdata = ReplicaMessage::<MockProof>::StopData(next_regency, DecisionLog::new());
            replica_to_replica.send(serialize_message(stopdata, cert.clone())).await.unwrap();
        }

        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Valid));
        for (_, _, _) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
            let mut logs = HashMap::new();
            logs.insert(MY_ID, log.clone());
            let sync = ReplicaMessage::Sync(next_regency, logs);
            let leader_cert = fixture.replicas_info[MY_ID].2.clone();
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
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();
        let send_sync = async |regency: RegencyNumber,
                               leader: CertificateDer<'static>,
                               log: DecisionLog<MockProof>| {
            for (_, _, _) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
                let mut logs = HashMap::new();
                logs.insert(MY_ID, log.clone());
                let sync = ReplicaMessage::<MockProof>::Sync(regency, logs);
                replica_to_replica.send(serialize_message(sync, leader.clone())).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (_, _, cert) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        // Send 3 StopData messages to reach the n-f quorum
        for (_, _, cert) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
            let stopdata = ReplicaMessage::<MockProof>::StopData(next_regency, DecisionLog::new());
            replica_to_replica.send(serialize_message(stopdata, cert.clone())).await.unwrap();
        }

        // Wrong regency number
        let wrong_reg = 0;
        send_sync(wrong_reg, fixture.replicas_info[MY_ID].2.clone(), DecisionLog::new()).await;
        // Wrong leader
        let leader = fixture.replicas_info[0].2.clone();
        send_sync(next_regency, leader, DecisionLog::new()).await;
        // Malformed log with a missing sequence number
        let mut log = DecisionLog::new();
        log.insert((Decision::new(vec![], 1), MockProof::Valid));
        log.insert((Decision::new(vec![], 3), MockProof::Valid));
        send_sync(next_regency, fixture.replicas_info[MY_ID].2.clone(), log).await;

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
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();
        let send_stopdata = async |log: DecisionLog<MockProof>| {
            // Send 3 StopData messages to ensure that the malformed logs are not counted
            // towards the StopData quorum
            for (_, _, cert) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
                let stopdata = ReplicaMessage::<MockProof>::StopData(next_regency, log.clone());
                replica_to_replica.send(serialize_message(stopdata, cert.clone())).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (_, _, cert) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::<MockProof>::Stop(next_regency, HashMap::default());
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
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (_, _, cert) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        // Correct leader, but wrong regency number.
        // Send 3 StopData messages to ensure that the malformed messages are not counted
        // towards the StopData quorum
        let wrong_regency = 0;
        for (_, _, cert) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
            let stopdata = ReplicaMessage::<MockProof>::StopData(wrong_regency, DecisionLog::new());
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
        let my_cert = fixture.replicas_info[MY_ID].2.clone();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        // Executed once upon reaching the quorum
        fixture.replica.sender.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        fixture.replica.sender.expect_broadcast().never();
        let _ = fixture.replica.regency.start_change();
        // Replica 1 is expected to be the new leader
        let next_regency = fixture.replica.regency.next();
        assert_eq!(next_regency, EXPECTED_NEXT);

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (_, _, cert) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::<MockProof>::Stop(next_regency, HashMap::default());
            replica_to_replica.send(serialize_message(stop, cert.clone())).await.unwrap();
        }
        // Send StopData to the wrong leader
        let stopdata = ReplicaMessage::<MockProof>::StopData(next_regency, DecisionLog::new());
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
        let expected_leader_addr = fixture.replicas_info[1].0;

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.sender.expect_send().return_once(move |leader, msg| {
            assert_eq!(leader, expected_leader_addr);
            let msg = deserialize::<ReplicaMessage<MockProof>>(&msg).expect("Wrong type");
            match msg {
                ReplicaMessage::StopData(leader_idx, _) => {
                    assert_eq!(leader_idx, 1, "Wrong proposed leader");
                    log::info!("Regency change occurred");
                }
                _ => panic!("Should not be reachable"),
            }

            tokio::spawn(async { Ok(()) })
        });

        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (_, _, cert) in fixture.replicas_info.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::<MockProof>::Stop(next_regency, HashMap::default());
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
        let _ = fixture.replica.regency.start_change();
        let next_reg = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages with the same replica as the source
        let cert = fixture.replicas_info[1].2.clone();
        for _ in 0..REPLICA_ID_COUNT - 1 {
            let stop = ReplicaMessage::<MockProof>::Stop(next_reg, HashMap::default());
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
        fixture.replica.sender.expect_broadcast().never();
        fixture.replica.consensus.expect_propose().never();

        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.start_change();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_signer).unwrap();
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
            .build()
            .unwrap();
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().return_once(|_, _, _| {});
        fixture.replica.sender.expect_broadcast().returning(|_, msg| {
            let msg = deserialize::<ReplicaMessage<MockProof>>(msg).expect("Wrong type");
            match msg {
                ReplicaMessage::Forwarded(_) => log::info!("Broadcasting Forwarded"),
                ReplicaMessage::Stop(regency, requests) => {
                    log::info!("Broadcasting Stop");
                    assert_eq!(regency, 1, "Regency number mismatch");
                    assert_eq!(requests.len(), 1, "Requests count mismatch");
                    assert_eq!(requests.iter().last().unwrap().1.data().client(), CLIENT_ID);
                }
                _ => panic!("Should not be reachable"),
            }
            vec![]
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_signer).unwrap();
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
            .build()
            .unwrap();
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().return_once(move |_, batch, _| {
            let request_id = *batch[0].data().id();
            log::info!("VP-Propose on request with seq {}", request_id.1);
            assert_eq!(request_id, (CLIENT_ID, 1));
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let req = Request::new(CLIENT_ID, 1, vec![]);
        let req = signed_request(req, &fixture.client_signer).unwrap();
        let forwarded = ReplicaMessage::<MockProof>::Forwarded(vec![req]);
        let source = fixture.replicas_info[1].2.clone();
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
        fixture.replica.consensus.expect_propose().return_once(|_, _, _| {});
        fixture.replica.sender.expect_broadcast().return_once(|_, msg| {
            let forwarded = deserialize::<ReplicaMessage<MockProof>>(msg).expect("Wrong type");
            assert!(matches!(forwarded, ReplicaMessage::Forwarded(_)), "Wrong variant");
            vec![]
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_signer).unwrap();
        client_to_replica.send(serialize_message(request, fixture.client_cert)).await.unwrap();
        assert_task_does_not_panic(task, assert_wait).await;
    }

    #[tokio::test]
    async fn full_normal_phase() {
        // Simulate a counter app that is sent value 0 and is expected to reply with 1
        const START_VALUE: u32 = 0;
        const EXPECTED_ANSWER: u32 = START_VALUE + 1;
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(100);
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .private_key(private_key)
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, config, public_key);
        let (net_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);

        let mut seq = mockall::Sequence::new();

        let net_to_replica_ = net_to_replica.clone();
        let own_cert = fixture.replicas_info[0].2.clone();
        let own_signer = fixture.replica_signer.clone();
        fixture.replica.consensus.expect_propose().in_sequence(&mut seq).return_once(
            move |_, batch, _| {
                log::info!("Replica proposes batch to VP-Consensus");
                let proto = MockVPProtocol(batch);
                let signed = Signed::from_signer(proto, &own_signer).unwrap();
                tokio::spawn(async move {
                    let _ = net_to_replica_.send(serialize_message(&signed, own_cert)).await;
                });
            },
        );
        fixture.replica.consensus.expect_handle_message().in_sequence(&mut seq).return_once(
            move |_, batch, _| {
                log::info!("VP-Consensus sends its decision to the Replica");
                let ids = batch.data().0.iter().map(|r| *r.data().id()).collect();
                Some(vec![(Decision::new(ids, 1), MockProof::Valid)])
            },
        );
        fixture.replica.consensus.expect_verify_proof().in_sequence(&mut seq).returning(|p| {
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
            let signed = deserialize::<Signed<Reply>>(&msg).unwrap();
            let (reply, _signature) = signed.into();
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
        let request = signed_request(request, &fixture.client_signer).unwrap();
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
            .build()
            .unwrap();
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_signer).unwrap();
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
            .build()
            .unwrap();
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, config, public_key).with_default_consensus();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.receiver.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().return_once(|instance, batch, _| {
            assert!(!batch.is_empty());
            assert_eq!(*batch[0].data().id(), (CLIENT_ID, 1));
            assert_eq!(instance, 1);
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_signer).unwrap();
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

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let wrong_seq = 10;
        let request = Request::new(CLIENT_ID, wrong_seq, vec![]);
        let request = signed_request(request, &fixture.client_signer).unwrap();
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
        replicas_info: Vec<(NodeAddr, PublicKey, CertificateDer<'static>)>,
        replica_signer: PrivateKey,
        client_cert: CertificateDer<'static>,
        client_signer: PrivateKey,
    }

    impl Fixture {
        fn new(replica_count: usize, config: ReplicaConfig, public_key: PublicKey) -> Self {
            let _ =
                env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

            let keypairs: Vec<_> = (0..replica_count).map(|_| generate_key_pair()).collect();
            let mut keys = generate_private_public_keys(&keypairs);
            let replica_signer = keys[config.id].0.clone();
            let certs = generate_certs(&keypairs);
            keys[config.id] = (config.private_key.clone(), public_key);
            let replicas_info: Vec<_> = (0..replica_count)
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
            let client_info = vec![(CLIENT_ADDR, client_keys.1, client_cert.clone())];

            let trusted_replicas = Trusted::new(replicas_info.clone());

            Fixture {
                replica: Replica::new(
                    trusted_replicas,
                    Trusted::new(client_info),
                    MockVPConsensus::new(),
                    config,
                    MockState::new(),
                    (MockSender::new(), MockReceiver::new()),
                ),
                replicas_info,
                replica_signer,
                client_cert,
                client_signer: client_keys.0,
            }
        }

        fn with_default_consensus(mut self) -> Self {
            self.replica.consensus.expect_handle_message().return_const(None);
            self.replica.consensus.expect_verify_proof().returning(|p| {
                if matches!(p, MockProof::Valid) { Ok(()) } else { Err("Not valid".into()) }
            });
            self
        }
    }

    fn default_config(id: NodeId, key: PrivateKey) -> ReplicaConfig {
        ReplicaConfigBuilder::new()
            .id(id)
            .private_key(key)
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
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
