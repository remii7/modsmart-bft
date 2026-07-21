use std::{collections::HashMap, mem};

use network::{
    crypto::pk::{Signed, Verifier},
    p2p::peer::{Contact, Peer},
    trust::Trusted,
};
use serde::{Deserialize, Serialize};
use serde_wrapper::{deserialize_no_log, serialize};

use crate::{
    node::{
        config::ReplicaConfig,
        log::DecisionLog,
        regency::{Regency, StopDataError, StopError, StopQuorum, StopQuorumThreshold, SyncError},
        state::State,
        timeout::TimeoutManager,
    },
    request::{Reply, Request},
    types::{
        ClientAddr, ConsensusInstance, RegencyNumber, ReplicaAddr, RequestId, RequestsById,
        Sequence,
    },
    vpconsensus::{Decision, VPConsensus},
};

/// Types of Mod-SMaRt messages sent among replicas as per the paper.
#[derive(Serialize, Deserialize)]
enum ReplicaMessage {
    Forwarded(Vec<Signed<Request>>),
    Stop(RegencyNumber, RequestsById),
    StopData(RegencyNumber, DecisionLog),
    Sync(RegencyNumber, HashMap<ReplicaAddr, DecisionLog>),
}

/// Models a Mod-SMaRt replica holding a [`State`] (the service), a VP-Consensus implementation and
/// a [`Peer`] instance for communicating with trusted clients and replicas.
pub struct Replica<S, P, C, D>
where
    S: State,
    P: Peer,
    C: VPConsensus,
    D: Verifier<Decision>,
{
    replicas: Trusted,
    clients: Trusted,
    consensus: C,
    config: ReplicaConfig,
    state: S,
    peer: P,
    decision_verifier: D,
    regency: Regency,
    to_order: RequestsById,
    last_sequence: HashMap<ClientAddr, Sequence>, // lastSeq
    timer: TimeoutManager,
    decision_log: DecisionLog,
    // TODO Move to Regency
    decided: DecisionLog,
    current_instance: Option<ConsensusInstance>, // currentCons
}

impl<S, P, C, D> Replica<S, P, C, D>
where
    S: State,
    P: Peer,
    C: VPConsensus,
    D: Verifier<Decision>,
{
    /// Creates a new [`Replica`].
    pub fn new(
        replicas: Trusted, clients: Trusted, consensus: C, config: ReplicaConfig, state: S,
        peer: P, decision_verifier: D,
    ) -> Self {
        let regency = Regency::new(config.id, replicas.contacts().len());
        let timer = TimeoutManager::new(config.timeout_buffer_size, config.request_timeout);
        Self {
            replicas,
            clients,
            config,
            consensus,
            state,
            peer,
            decision_verifier,
            regency,
            to_order: RequestsById::default(),
            last_sequence: HashMap::default(),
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
                Some(decision) = self.consensus.on_decision().recv() => {
                    self.handle_decision(decision).await;
                },
                Some(msg) = self.peer.rx().recv() => {
                    if let Ok(repl_msg) = deserialize_no_log::<ReplicaMessage>(&msg.data) {
                        self.handle_replica_message(repl_msg, msg.source).await;
                    } else if let Ok(request) = deserialize_no_log::<Signed<Request>>(&msg.data) {
                        self.handle_request(request).await;
                    }
                },
                _ = self.timer.rx_first_timeout.recv_many(&mut first_timeouts, bufsize) => {
                    self.handle_first_timeouts(&mut first_timeouts).await;
                },
                _ = self.timer.rx_second_timeout.recv_many(&mut second_timeouts, bufsize) => {
                    self.handle_second_timeouts(&mut second_timeouts).await;
                },
            }
        }
    }

    /// Implementation of `RequestReceived` from algorithm 2, line 20.
    async fn handle_request(&mut self, request: Signed<Request>) {
        let (data, signature) = (request.data(), request.signature());
        if !self.is_request_valid(data, signature) {
            return;
        }

        let request_id = data.id;
        log::info!("Processing new request: {request_id:?}");
        self.last_sequence.insert(data.client(), data.sequence());
        self.to_order.insert(data.id, request);
        if self.regency.changing() {
            log::info!("VP-Propose delayed due to ongoing regency change");
        } else {
            self.timer.start_first(request_id).await;
            self.try_propose();
        }
    }

    fn is_request_valid(&mut self, request: &Request, signature: &[u8]) -> bool {
        let Some(client_pub_key) = self.clients.public_key_by_addr(request.client()) else {
            log::warn!("Unknown client: {}", request.client());
            return false;
        };
        if let Err(e) = client_pub_key.verify(request, signature) {
            log::warn!("Invalid proof for request {:?}: {e}", request.id);
            return false;
        };
        let expected_sequence = self.last_sequence.get(&request.client()).unwrap_or(&0) + 1;
        if expected_sequence != request.sequence() {
            log::warn!(
                "Invalid request from {}: sequence is {}, expected {expected_sequence}",
                request.client(),
                request.sequence(),
            );
            return false;
        }
        true
    }

    /// Implementation of the event handler that may trigger VP-Propose from algorithm 2, line 3.
    fn try_propose(&mut self) {
        if self.regency.changing() || self.to_order.is_empty() || self.current_instance.is_some() {
            return;
        }
        let batch = (self.config.fairness_predicate)(&self.to_order.values().collect());
        if batch.is_empty() {
            log::error!("Selected an empty batch while there are still pending requests");
            return;
        }
        log::info!("Proposing batch of {} request(s)", batch.len());
        self.current_instance = Some(self.decision_log.highest_instance() + 1);
        let leader = self.regency.current_leader_id();
        self.consensus.propose(self.current_instance.unwrap(), leader, batch);
    }

    /// Implementation of the VP-Decide handler from algorithm 2, line 7.
    async fn handle_decision(&mut self, decision: Signed<Decision>) {
        if self.regency.changing() {
            self.decided.insert(decision);
            return;
        }
        match self.current_instance {
            Some(i) if i == *decision.data().instance() => self.current_instance = None,
            _ => (),
        }
        self.timer.cancel_all(decision.data().value().iter().map(|r| &r.data().id).collect()).await;
        for request in decision.data().value() {
            let request = request.data();
            self.to_order.remove(&request.id);
            let result = self.state.execute(&request.command);
            if let Ok(reply) = serialize(&Reply { sequence: request.sequence(), result }) {
                let client_id = request.client();
                self.peer.send(self.clients.contact_by_addr(client_id).unwrap(), reply);
            }
        }
        self.decision_log.insert(decision);
        // Calling VP-Propose as 'current_instance' may have changed
        self.try_propose();
    }

    async fn handle_first_timeouts(&mut self, timeouts: &mut Vec<RequestId>) {
        if timeouts.is_empty() {
            log::warn!("Called first timeouts handler with no timeouts to process.");
            return;
        }
        let to_forward = timeouts.iter().map(|id| self.to_order[id].clone()).collect();
        let Ok(msg) = serialize(&ReplicaMessage::Forwarded(to_forward)) else {
            return;
        };
        self.peer.broadcast(self.replicas.contacts(), &msg);
        for id in timeouts.iter() {
            self.timer.start_second(*id).await;
        }
        timeouts.clear();
    }

    async fn handle_second_timeouts(&mut self, timeouts: &mut Vec<RequestId>) {
        if timeouts.is_empty() {
            log::warn!("Called second timeouts handler with no timeouts to process.");
            return;
        }
        let requests = timeouts.iter().map(|id| (*id, self.to_order[id].clone())).collect();
        timeouts.clear();
        self.start_regency_change(&requests).await;
    }

    /// Implementation of `StartRegencyChange` from algorithm 3, line 5.
    async fn start_regency_change(&mut self, timed_out: &RequestsById) {
        if self.regency.start_change().is_err() {
            return;
        }
        self.timer.cancel_all(self.to_order.keys().collect()).await;
        let stop_message = ReplicaMessage::Stop(self.regency.next(), timed_out.clone());
        if let Ok(stop_message) = serialize(&stop_message) {
            self.peer.broadcast(self.replicas.contacts(), &stop_message);
        }
    }

    /// Handles messages exchanged among replicas in algorithms 2 and 3.
    async fn handle_replica_message(&mut self, msg: ReplicaMessage, sender: ReplicaAddr) {
        match msg {
            ReplicaMessage::Forwarded(requests) => {
                log::info!("{} request(s) forwarded by {}", requests.len(), sender);
                for request in requests {
                    self.handle_request(request).await;
                }
            }
            ReplicaMessage::Stop(regency, requests) => {
                self.handle_stop(regency, requests, sender).await;
            }
            ReplicaMessage::StopData(regency, log) => {
                self.handle_stopdata(regency, log, sender);
            }
            ReplicaMessage::Sync(regency, logs) => {
                self.handle_sync(regency, logs, sender).await;
            }
        }
    }

    async fn handle_stop(
        &mut self, reg: RegencyNumber, requests: RequestsById, sender: ReplicaAddr,
    ) {
        match self.regency.try_add_stop_vote(reg, sender, requests) {
            Err(StopError::OutOfSync) => {
                let expected = self.regency.current() + 1;
                log::warn!("Invalid Stop from {sender}: got regency {reg}, expected {expected}");
                return;
            }
            Ok(StopQuorum::NotReached) => return,
            Ok(StopQuorum::Reached(threshold, tmp)) => {
                // TODO Extract into a function without borrowing self
                let m_prime = tmp
                    .iter()
                    .filter(|&r| {
                        let req_data = r.1.data();
                        let Some(key) = self.clients.public_key_by_addr(req_data.client()) else {
                            return false;
                        };
                        key.verify(req_data, &r.1.signature()).is_ok()
                            && req_data.sequence() > self.last_sequence[&req_data.client()]
                    })
                    .map(|r| (*r.0, r.1.clone()))
                    .collect();
                self.start_regency_change(&m_prime).await;
                self.to_order.extend(m_prime);
                if matches!(threshold, StopQuorumThreshold::GreaterThanF) {
                    return;
                }
            }
        }
        log::info!("New leader: {}", self.leader_addr());
        for request_id in self.to_order.keys() {
            self.timer.start_first(*request_id).await;
        }
        if let Ok(data) = serialize(&ReplicaMessage::StopData(reg, self.decision_log.clone())) {
            self.peer.send(self.leader_contact(), data);
        }
    }

    fn handle_stopdata(&mut self, regency: RegencyNumber, log: DecisionLog, sender: ReplicaAddr) {
        let predicate =
            |d: &Signed<Decision>| self.decision_verifier.verify(d.data(), d.signature()).is_ok();
        let sync = match self.regency.try_add_stopdata_log(regency, log, sender, predicate) {
            Err(StopDataError::OutOfSync) => {
                log::warn!("Invalid StopData from {sender}: regency {regency} is not current");
                return;
            }
            Err(StopDataError::WrongLeader) => {
                log::warn!("Invalid StopData from {sender}: I'm not the current leader");
                return;
            }
            Err(StopDataError::InvalidLog) => {
                log::warn!("Invalid StopData from {sender}: log is not valid");
                return;
            }
            Ok(None) => return,
            Ok(Some(res)) => res,
        };
        if let Ok(sync_msg) = serialize(&ReplicaMessage::Sync(regency, sync)) {
            self.peer.broadcast(self.replicas.contacts(), &sync_msg);
        }
    }

    async fn handle_sync(
        &mut self, regency: RegencyNumber, logs: HashMap<ReplicaAddr, DecisionLog>,
        sender: ReplicaAddr,
    ) {
        if sender != self.leader_addr() {
            log::warn!("Invalid Sync from {}: expected leader is {}", sender, self.leader_addr());
            return;
        }
        let predicate =
            |d: &Signed<Decision>| self.decision_verifier.verify(d.data(), d.signature()).is_ok();
        let mut largest_sync = match self.regency.check_sync_logs(regency, logs, predicate) {
            Err(SyncError::OutOfSync) => {
                log::warn!("Invalid Sync from {sender}: regency {regency} does not need syncing");
                return;
            }
            Ok(None) => return,
            Ok(Some(res)) => res,
        };

        let declog_highest_instance = self.decision_log.highest_instance();
        let largest_log: &mut DecisionLog =
            select_largest(&mut largest_sync, &mut self.decision_log, &mut self.decided);
        let largest_next_instance = largest_log.highest_instance() + 1;

        let _ = self.regency.end_change();
        for (instance, decision) in mem::take(largest_log).into() {
            if instance > declog_highest_instance {
                self.handle_decision(decision).await;
            }
        }
        match self.current_instance {
            Some(i) if i == largest_next_instance => {
                self.consensus.timeout(i, self.regency.current_leader_id(), self.regency.current());
            }
            _ => self.current_instance = None,
        }

        log::info!("Ending synchronization phase");
        self.try_propose();
    }

    fn leader_contact(&self) -> Contact {
        self.replicas.contact(self.regency.current_leader_id()).unwrap()
    }

    fn leader_addr(&self) -> ReplicaAddr {
        self.replicas.contacts()[self.regency.current_leader_id()].address
    }
}

fn select_largest<'a>(
    largest_sync: &'a mut DecisionLog, decision_log: &'a mut DecisionLog,
    decided: &'a mut DecisionLog,
) -> &'a mut DecisionLog {
    if largest_sync.len() > decision_log.len() && largest_sync.len() > decided.len() {
        largest_sync
    } else if decision_log.len() > decided.len() {
        decision_log
    } else {
        decided
    }
}

#[cfg(test)]
mod tests {
    use network::crypto::keygen::{derive_private_public_keys, generate_key_pair};
    use network::crypto::pk::{PrivateKey, PublicKey};
    use network::p2p::peer::*;
    use network::trust::Trusted;
    use serde::Serialize;
    use serde_wrapper::{deserialize, serialize};
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };
    use tokio::{sync::mpsc, time::timeout};

    use crate::tests::common::{MockDecisionVerifier, MockPeer, signed_decision, signed_request};
    use crate::vpconsensus::MockVPConsensus;
    use crate::{
        node::{
            config::{ReplicaConfig, ReplicaConfigBuilder},
            log::DecisionLog,
            replica::{Replica, ReplicaMessage},
            state::MockState,
        },
        request::{Reply, Request},
        tests::common::{HOSTNAME, assert_task_does_not_panic, mock_fair},
        types::{ClientAddr, RegencyNumber, ReplicaAddr, ReplicaId},
        vpconsensus::Decision,
    };

    const REPLICA_ID_COUNT: usize = 4;
    const CLIENT_ID: ClientAddr = ClientAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6000);

    const DEFAULT_ASSERT_WAIT: Duration = Duration::from_millis(200);
    const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(100);
    const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
    const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;

    const CHANNEL_SIZE: usize = 32;

    #[tokio::test]
    async fn reject_request_if_client_is_unknown() {
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(0)).with_default_consensus_rx();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Unknown client sends its request
        let unknown_client = "127.0.0.1:6789".parse().unwrap();
        let (priv_key, _) = derive_private_public_keys(&generate_key_pair());
        let req = Request::new(unknown_client, 1, vec![]);
        let req = signed_request(req, &priv_key).unwrap();
        client_to_replica.send(make_message(req, CLIENT_ID)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_forwarded_request_if_proof_is_invalid() {
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(0)).with_default_consensus_rx();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // A faulty replica signs the request, then wraps it in a FORWARDED message
        let (priv_key, _) = derive_private_public_keys(&generate_key_pair());
        let req = Request::new(CLIENT_ID, 1, vec![]);
        let req = signed_request(req, &priv_key).unwrap();
        let forwarded = ReplicaMessage::Forwarded(vec![req]);
        let source = fixture.replica_contacts[1].0.address;
        replica_to_replica.send(make_message(forwarded, source)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn full_sync_phase() {
        const MY_ID: ReplicaId = 1;
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(MY_ID)).with_default_consensus_rx();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        // Executed once upon reaching the second Stop quorum and upon triggering VP-Decide
        fixture.replica.peer.expect_send().returning(|_, _| tokio::spawn(async { Ok(()) }));
        // Executed once upon reaching the StopData quorum
        fixture.replica.peer.expect_broadcast().return_once(|_, _| vec![]);
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_contacts[..REPLICA_ID_COUNT - 1].iter() {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            replica_to_replica.send(make_message(stop, source.address)).await.unwrap();
        }
        // Send 3 StopData messages to reach the n-f quorum
        for (source, _) in fixture.replica_contacts[..REPLICA_ID_COUNT - 1].iter() {
            let stopdata = ReplicaMessage::StopData(next_regency, DecisionLog::new());
            replica_to_replica.send(make_message(stopdata, source.address)).await.unwrap();
        }

        let mut log = DecisionLog::new();
        let decision = Decision::new(MY_ID, vec![], 1);
        log.insert(signed_decision(decision, &fixture.replica_signer).unwrap());
        for (_, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
            let mut logs = HashMap::new();
            logs.insert(fixture.replica_contacts[MY_ID].0.address, log.clone());
            let sync = ReplicaMessage::Sync(next_regency, logs);
            let leader = fixture.replica_contacts[MY_ID].0.address;
            replica_to_replica.send(make_message(sync, leader)).await.unwrap();
        }

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_sync_if_regency_num_is_wrong_or_logs_are_invalid() {
        const MY_ID: ReplicaId = 1;
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(MY_ID)).with_default_consensus_rx();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        // Expected to execute once upon reaching the Stop quorum.
        fixture.replica.peer.expect_send().return_once(|_, msg| {
            if deserialize::<Reply>(&msg).is_ok() {
                panic!("Made it past the sync phase")
            }
            tokio::spawn(async { Ok(()) })
        });
        // Executed once upon reaching the StopData quorum
        fixture.replica.peer.expect_broadcast().return_once(|_, _| vec![]);
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();
        let send_sync = async |regency: RegencyNumber, leader: Contact, log: DecisionLog| {
            for (_, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
                let mut logs = HashMap::new();
                logs.insert(fixture.replica_contacts[MY_ID].0.address, log.clone());
                let sync = ReplicaMessage::Sync(regency, logs);
                replica_to_replica.send(make_message(sync, leader.address)).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            replica_to_replica.send(make_message(stop, source.address)).await.unwrap();
        }
        // Send 3 StopData messages to reach the n-f quorum
        for (source, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
            let stopdata = ReplicaMessage::StopData(next_regency, DecisionLog::new());
            replica_to_replica.send(make_message(stopdata, source.address)).await.unwrap();
        }

        // Wrong regency number
        let wrong_reg = 0;
        send_sync(wrong_reg, fixture.replica_contacts[MY_ID].0.clone(), DecisionLog::new()).await;
        // Wrong leader
        let leader = fixture.replica_contacts[0].0.clone();
        send_sync(next_regency, leader, DecisionLog::new()).await;
        // Malformed log with a missing sequence number
        let key = &fixture.replica_signer;
        let mut log = DecisionLog::new();
        log.insert(signed_decision(Decision::new(MY_ID, vec![], 1), key).unwrap());
        log.insert(signed_decision(Decision::new(MY_ID, vec![], 3), key).unwrap());
        send_sync(next_regency, fixture.replica_contacts[MY_ID].0.clone(), log).await;

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_log_is_invalid() {
        // Proper leader
        const MY_ID: ReplicaId = 1;
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(MY_ID)).with_default_consensus_rx();
        let signer = fixture.replica_signer;

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        // Executed once upon reaching the quorum
        fixture.replica.peer.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        fixture.replica.peer.expect_broadcast().never();
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();
        let send_stopdata = async |log: DecisionLog| {
            // Send 3 StopData messages to ensure that the malformed logs are not counted
            // towards the StopData quorum
            for (source, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
                let stopdata = ReplicaMessage::StopData(next_regency, log.clone());
                replica_to_replica.send(make_message(stopdata, source.address)).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            replica_to_replica.send(make_message(stop, source.address)).await.unwrap();
        }
        // Send 3 logs missing a consensus instance
        let mut log = DecisionLog::new();
        log.insert(signed_decision(Decision::new(MY_ID, vec![], 1), &signer).unwrap());
        log.insert(signed_decision(Decision::new(MY_ID, vec![], 3), &signer).unwrap());
        send_stopdata(log).await;
        // Send 3 logs containing a decision signed with the wrong key
        let wrong_key = derive_private_public_keys(&generate_key_pair()).0;
        let mut log = DecisionLog::new();
        log.insert(signed_decision(Decision::new(MY_ID, vec![], 1), &wrong_key).unwrap());
        send_stopdata(log).await;

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_regency_number_is_wrong() {
        // Proper leader
        const MY_ID: ReplicaId = 1;
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(MY_ID)).with_default_consensus_rx();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        // Executed once upon reaching the quorum
        fixture.replica.peer.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        fixture.replica.peer.expect_broadcast().never();
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            replica_to_replica.send(make_message(stop, source.address)).await.unwrap();
        }
        // Correct leader, but wrong regency number.
        // Send 3 StopData messages to ensure that the malformed messages are not counted
        // towards the StopData quorum
        let wrong_regency = 0;
        for (source, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
            let stopdata = ReplicaMessage::StopData(wrong_regency, DecisionLog::new());
            replica_to_replica.send(make_message(stopdata, source.address)).await.unwrap();
        }
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_sent_to_the_wrong_leader() {
        const MY_ID: ReplicaId = 0;
        const EXPECTED_NEXT: ReplicaId = 1;
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(MY_ID)).with_default_consensus_rx();
        let my_address = fixture.replica_contacts[MY_ID].0.address;

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        // Executed once upon reaching the quorum
        fixture.replica.peer.expect_send().return_once(|_, _| tokio::spawn(async { Ok(()) }));
        // Should never be executed when rejecting StopData
        fixture.replica.peer.expect_broadcast().never();
        let _ = fixture.replica.regency.start_change();
        // Replica 1 is expected to be the new leader
        let next_regency = fixture.replica.regency.next();
        assert_eq!(next_regency, EXPECTED_NEXT);

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            replica_to_replica.send(make_message(stop, source.address)).await.unwrap();
        }
        // Send StopData to the wrong leader
        let stopdata = ReplicaMessage::StopData(next_regency, DecisionLog::new());
        replica_to_replica.send(make_message(stopdata, my_address)).await.unwrap();
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn advance_regency_after_receiving_2f_plus_1_stop_messages() {
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(0)).with_default_consensus_rx();
        let expected_leader_addr = fixture.replica_contacts[1].0.address;

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.peer.expect_send().return_once(move |leader, msg| {
            assert_eq!(leader.address, expected_leader_addr);
            let msg = deserialize::<ReplicaMessage>(&msg).expect("Wrong type");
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
        for (source, _) in fixture.replica_contacts.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            replica_to_replica.send(make_message(stop, source.address)).await.unwrap();
        }
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stop_msg_if_duplicate() {
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(0)).with_default_consensus_rx();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.peer.expect_send().never();

        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.start_change();
        let next_reg = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages with the same replica as the source
        let source = fixture.replica_contacts[1].0.address;
        for _ in 0..REPLICA_ID_COUNT - 1 {
            let stop = ReplicaMessage::Stop(next_reg, HashMap::default());
            replica_to_replica.send(make_message(stop, source)).await.unwrap();
        }
        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn do_not_propose_while_synchronizing() {
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(0)).with_default_consensus_rx();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.peer.expect_broadcast().never();
        fixture.replica.consensus.expect_propose().never();

        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.start_change();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_keys.0).unwrap();
        client_to_replica.send(make_message(request, CLIENT_ID)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_second_timeout_and_start_regency_change() {
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(10);
        const ASSERT_WAIT: Duration = Duration::from_millis(100);
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, config).with_default_consensus_rx();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().return_once(|_, _, _| {});
        fixture.replica.peer.expect_broadcast().returning(|_, msg| {
            let msg = deserialize::<ReplicaMessage>(msg).expect("Wrong type");
            match msg {
                ReplicaMessage::Forwarded(_) => log::info!("Broadcasting Forwarded"),
                ReplicaMessage::Stop(regency, requests) => {
                    log::info!("Broadcasting Stop");
                    assert_eq!(regency, 1, "Regency number mismatch");
                    assert_eq!(requests.len(), 1, "Requests count mismatch");
                    assert!(requests.iter().last().unwrap().1.data().client() == CLIENT_ID);
                }
                _ => panic!("Should not be reachable"),
            }
            vec![]
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_keys.0).unwrap();
        client_to_replica.send(make_message(request, CLIENT_ID)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn correctly_handle_forwarded_requests() {
        // Don't let the first timeout trigger
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const ASSERT_WAIT: Duration = Duration::from_millis(50);
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, config).with_default_consensus_rx();

        let (replica_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().return_once(move |_, _, batch| {
            let request = &batch[0];
            log::info!("VP-Propose on request with seq {}", request.data().sequence());
            assert_eq!(request.data().sequence(), 1);
            assert_eq!(request.data().client(), CLIENT_ID);
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let req = Request::new(CLIENT_ID, 1, vec![]);
        let req = signed_request(req, &fixture.client_keys.0).unwrap();
        let forwarded = ReplicaMessage::Forwarded(vec![req]);
        let source = fixture.replica_contacts[1].0.address;
        replica_to_replica.send(make_message(forwarded, source)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_first_timeout() {
        // Wait just enough so as to trigger the first timeout, but not the second
        const ASSERT_WAIT: Duration =
            Duration::from_millis(DEFAULT_REQUEST_TIMEOUT.as_millis() as u64 + 10);
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(0)).with_default_consensus_rx();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().return_once(|_, _, _| {});
        fixture.replica.peer.expect_broadcast().return_once(|_, msg| {
            let forwarded = deserialize::<ReplicaMessage>(msg).expect("Wrong type");
            assert!(matches!(forwarded, ReplicaMessage::Forwarded(_)), "Wrong variant");
            vec![]
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_keys.0).unwrap();
        client_to_replica.send(make_message(request, CLIENT_ID)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn full_normal_phase() {
        // Simulate a counter app that is sent value 0 and is expected to reply with 1
        const START_VALUE: u32 = 0;
        const EXPECTED_ANSWER: u32 = START_VALUE + 1;
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(100);
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, config);
        let (consensus_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.consensus.expect_on_decision().return_var(rx);
        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);

        let mut sequence = mockall::Sequence::new();

        let key = fixture.replica_signer.clone();
        fixture.replica.consensus.expect_propose().in_sequence(&mut sequence).return_once(
            move |_, _, batch| {
                log::info!("VP-Consensus sends its decision to the replica");
                let req = batch[0].clone();
                let decision = Decision::new(0, vec![req], 1);
                let decision = signed_decision(decision, &key).unwrap();
                tokio::spawn(async move {
                    let _ = consensus_to_replica.send(decision).await;
                });
            },
        );
        fixture.replica.state.expect_execute().in_sequence(&mut sequence).return_once(|cmd| {
            log::info!("Replica executes the command");
            let number = deserialize::<u32>(cmd).unwrap();
            serialize(&(number + 1)).unwrap()
        });
        let (tx_answer, mut rx_answer) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_send().in_sequence(&mut sequence).return_once(move |_, msg| {
            log::info!("Client receives a reply from the replica");
            let reply = deserialize::<Reply>(&msg).unwrap();
            let res = deserialize::<u32>(&reply.result).unwrap();
            tokio::spawn(async move {
                let _ = tx_answer.send(res).await;
            });

            tokio::spawn(async { Ok(()) })
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let n = serialize(&START_VALUE).unwrap();
        let request = Request::new(CLIENT_ID, 1, n);
        let request = signed_request(request, &fixture.client_keys.0).unwrap();
        client_to_replica.send(make_message(request, CLIENT_ID)).await.unwrap();
        tokio::task::yield_now().await;

        let answer = timeout(REQUEST_TIMEOUT, rx_answer.recv()).await;
        let answer = answer.expect("Timeout while waiting for the answer").expect("Channel error");
        assert_eq!(answer, EXPECTED_ANSWER);
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn discard_empty_batch() {
        // max_batch = 0
        let config =
            ReplicaConfigBuilder::new().id(0).fairness_predicate(mock_fair(0)).build().unwrap();
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, config).with_default_consensus_rx();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_keys.0).unwrap();
        client_to_replica.send(make_message(request, CLIENT_ID)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn propose_correctly_selected_batch() {
        // Don't let the first timeout trigger
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const ASSERT_WAIT: Duration = Duration::from_millis(250);
        let config = ReplicaConfigBuilder::new()
            .id(0)
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, config).with_default_consensus_rx();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        fixture.replica.consensus.expect_propose().return_once(|instance, _, batch| {
            assert!(!batch.is_empty());
            assert_eq!(batch[0].data().client(), CLIENT_ID);
            assert_eq!(instance, 1);
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(CLIENT_ID, 1, vec![]);
        let request = signed_request(request, &fixture.client_keys.0).unwrap();
        client_to_replica.send(make_message(request, CLIENT_ID)).await.unwrap();
        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_request_with_unexpected_seq_number() {
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(0)).with_default_consensus_rx();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        // Expecting VP-Propose not to be called
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let wrong_seq = 10;
        let request = Request::new(CLIENT_ID, wrong_seq, vec![]);
        let request = signed_request(request, &fixture.client_keys.0).unwrap();
        client_to_replica.send(make_message(request, CLIENT_ID)).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_client_message_if_it_is_not_a_request() {
        let mut fixture =
            Fixture::new(REPLICA_ID_COUNT, default_config(0)).with_default_consensus_rx();

        let (client_to_replica, rx) = mpsc::channel(CHANNEL_SIZE);
        fixture.replica.peer.expect_rx().return_var(rx);
        // Expecting VP-Propose not to be called
        fixture.replica.consensus.expect_propose().never();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let invalid = Vec::new();
        client_to_replica.send(Message { data: invalid, source: CLIENT_ID }).await.unwrap();
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    struct Fixture {
        replica: Replica<MockState, MockPeer, MockVPConsensus, MockDecisionVerifier>,
        replica_contacts: Vec<(Contact, PublicKey)>,
        replica_signer: PrivateKey,
        client_keys: (PrivateKey, PublicKey),
    }

    impl Fixture {
        fn new(replica_count: usize, config: ReplicaConfig) -> Self {
            let _ = env_logger::builder()
                .filter_level(log::LevelFilter::Trace)
                .is_test(true)
                .try_init();

            let key_pairs = generate_signer_verifier_pairs(replica_count);
            let replica_signer = key_pairs[config.id].0.clone();
            let replica_contacts: Vec<(Contact, PublicKey)> = (0..replica_count)
                .map(|i| {
                    (
                        Contact::new(
                            format!("127.0.0.1:{}", 5000 + i as u16).parse().unwrap(),
                            HOSTNAME.to_string(),
                        ),
                        key_pairs[i].1,
                    )
                })
                .collect();
            let client_keys = derive_private_public_keys(&generate_key_pair());
            let client_contact_and_key =
                vec![(Contact::new(CLIENT_ID, HOSTNAME.to_string()), client_keys.1)];

            let trusted_replicas = Trusted::new(replica_contacts.clone());
            let decision_verifier = MockDecisionVerifier { replicas: trusted_replicas.clone() };

            Fixture {
                replica: Replica::new(
                    trusted_replicas,
                    Trusted::new(client_contact_and_key),
                    MockVPConsensus::new(),
                    config,
                    MockState::new(),
                    MockPeer::new(),
                    decision_verifier,
                ),
                replica_contacts,
                replica_signer,
                client_keys,
            }
        }

        fn with_default_consensus_rx(mut self) -> Self {
            let (_, rx) = mpsc::channel(CHANNEL_SIZE);
            self.replica.consensus.expect_on_decision().return_var(rx);
            self
        }
    }

    fn default_config(id: ReplicaId) -> ReplicaConfig {
        ReplicaConfigBuilder::new()
            .id(id)
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap()
    }

    fn make_message<T: Serialize>(kind: T, source: ReplicaAddr) -> Message {
        Message { data: serialize(&kind).unwrap(), source }
    }

    fn generate_signer_verifier_pairs(count: usize) -> Vec<(PrivateKey, PublicKey)> {
        (0..count).map(|_| generate_key_pair()).map(|p| derive_private_public_keys(&p)).collect()
    }
}
