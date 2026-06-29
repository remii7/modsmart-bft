use std::{collections::HashMap, mem};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{
    common::{deserialize, serialize},
    node::{
        config::Config,
        decision::{Decision, DecisionLog},
        regency::{Regency, RegencyNumber, StopDataError, StopError, StopQuorum, SyncError},
        state::State,
        timeout::TimeoutManager,
    },
    p2p::peer::{MessageWithSource, Peer},
    trust::{PublicKey, Trust},
    types::{
        ClientAddr, ConsensusInstance, ReplicaAddr, ReplicaId, Reply, Request, RequestId,
        RequestsById, Sequence,
    },
    vpconsensus::VPConsensus,
};

/// Types of Mod-SMaRt messages sent among replicas as per the paper.
#[derive(Serialize, Deserialize)]
enum ReplicaMessage {
    Forwarded(Vec<(Request, ClientAddr)>),
    Stop(RegencyNumber, RequestsById),
    StopData(RegencyNumber, DecisionLog),
    Sync(RegencyNumber, HashMap<ReplicaAddr, DecisionLog>),
}

/// Models a Mod-SMaRt replica holding a [`State`] (`TState` type param, the app), a VP-Consensus
/// implementation (`TCons` type param) and two [`Peer`] instances for communicating with clients
/// and other replicas (`TPeer` type param).
pub struct Replica<TState: State, TPeer: Peer, TCons: VPConsensus> {
    id: ReplicaId,
    trust: Trust,
    config: Config,
    state: TState,
    client_front: (TPeer, mpsc::Receiver<MessageWithSource>),
    replica_front: (TPeer, mpsc::Receiver<MessageWithSource>),
    consensus: (TCons, mpsc::Receiver<Decision>),
    regency: Regency,
    to_order: RequestsById,
    last_sequence: HashMap<ClientAddr, Sequence>, // lastSeq
    timer: TimeoutManager,
    decision_log: DecisionLog,
    decided: DecisionLog,
    current_instance: Option<ConsensusInstance>, // currentCons
}

impl<TState: State, TPeer: Peer, TCons: VPConsensus> Replica<TState, TPeer, TCons> {
    /// Creates a new [`Replica<TState, TPeer, TCons>`].
    pub fn new(
        id: ReplicaId, replicas: Vec<(ReplicaAddr, PublicKey)>, config: Config, state: TState,
        client_front: (TPeer, mpsc::Receiver<MessageWithSource>),
        replica_front: (TPeer, mpsc::Receiver<MessageWithSource>),
        consensus: (TCons, mpsc::Receiver<Decision>),
    ) -> Self {
        let regency = Regency::new(id, replicas.len());
        let timer = TimeoutManager::new(config.timeout_buffer_size, config.request_timeout);
        Self {
            id,
            trust: Trust::new(replicas),
            config,
            state,
            client_front,
            replica_front,
            consensus,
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
                Some(msg) = self.client_front.1.recv() => {
                    if let Some(request) = deserialize::<Request>(&msg.data, msg.source) {
                        self.handle_request(request, msg.source).await;
                    }
                },
                Some(msg) = self.replica_front.1.recv() => self.handle_replica_message(msg).await,
                Some(decision) = self.consensus.1.recv() => self.handle_decision(decision).await,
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
    async fn handle_request(&mut self, request: Request, client_id: ClientAddr) {
        let expected_sequence = self.last_sequence.get(&client_id).unwrap_or(&0) + 1;
        if expected_sequence != request.sequence {
            log::warn!(
                "Request from {} with sequence {} (expected {})",
                client_id,
                request.sequence,
                expected_sequence,
            );
            return;
        }
        log::info!("Processing new request from {client_id}");
        let request_id = request.id;
        self.last_sequence.insert(client_id, expected_sequence);
        self.to_order.insert(request.id, (request, client_id));
        if self.regency.is_changing() {
            log::info!("VP-Propose delayed due to ongoing regency change");
        } else {
            self.timer.start_first(request_id).await;
            self.try_propose();
        }
    }

    /// Implementation of the event handler that may trigger VP-Propose from algorithm 2, line 3.
    fn try_propose(&mut self) {
        if self.regency.is_changing() || self.to_order.is_empty() || self.current_instance.is_some()
        {
            return;
        }
        let batch = (self.config.fairness_predicate)(&self.to_order.values().collect());
        if batch.is_empty() {
            log::error!("Selected an empty batch while there are still pending requests");
            return;
        }
        log::info!("Proposing batch of {} request(s)", batch.len());
        self.current_instance = Some(self.decision_log.highest_instance() + 1);
        self.consensus.0.propose(self.current_instance.unwrap(), &self.leader_addr(), batch);
    }

    /// Implementation of the VP-Decide handler from algorithm 2, line 7.
    async fn handle_decision(&mut self, decision: Decision) {
        if self.regency.is_changing() {
            self.decided.insert(decision);
            return;
        }
        match self.current_instance {
            Some(i) if i == decision.instance => self.current_instance = None,
            _ => (),
        }
        self.timer.cancel_all(decision.value.iter().map(|r| &r.0.id).collect()).await;
        for (request, client_id) in &decision.value {
            self.to_order.remove(&request.id);
            let result = self.state.execute(&request.command);
            if let Some(reply) = serialize(&Reply { sequence: request.sequence, result }) {
                let _ = self.client_front.0.send(*client_id, &self.config.hostname, reply).await;
            }
        }
        self.decision_log.insert(decision);
        // Calling VP-Propose as 'current_instance' has changed
        self.try_propose();
    }

    async fn handle_first_timeouts(&mut self, timeouts: &mut Vec<RequestId>) {
        if timeouts.is_empty() {
            log::warn!("Called handle_first_timeouts with no timeouts to process.");
            return;
        }
        let to_forward = timeouts.iter().map(|id| self.to_order[id].clone()).collect();
        let Some(msg) = serialize(&ReplicaMessage::Forwarded(to_forward)) else {
            return;
        };
        let _ = self
            .replica_front
            .0
            .broadcast(self.trust.endpoints(), &self.config.hostname, msg)
            .await;
        for id in timeouts.iter() {
            self.timer.start_second(*id).await;
        }
        timeouts.clear();
    }

    async fn handle_second_timeouts(&mut self, timeouts: &mut Vec<RequestId>) {
        if timeouts.is_empty() {
            log::warn!("Called handle_second_timeouts with no timeouts to process.");
            return;
        }
        let requests = timeouts.iter().map(|t| (*t, self.to_order[t].clone())).collect();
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
        if let Some(stop_message) = serialize(&stop_message) {
            let _ = self
                .replica_front
                .0
                .broadcast(self.trust.endpoints(), &self.config.hostname, stop_message)
                .await;
        }
    }

    /// Handles messages exchanged among replicas in algorithms 2 and 3.
    async fn handle_replica_message(&mut self, msg: MessageWithSource) {
        let Some(deserialized) = deserialize::<ReplicaMessage>(&msg.data, msg.source) else {
            return;
        };
        match deserialized {
            ReplicaMessage::Forwarded(requests) => {
                log::info!("{} request(s) forwarded by {}", requests.len(), msg.source);
                for request in requests {
                    self.handle_request(request.0, request.1).await;
                }
            }
            ReplicaMessage::Stop(regency, requests) => {
                self.handle_stop(regency, requests, msg.source).await;
            }
            ReplicaMessage::StopData(regency, log) => {
                self.handle_stopdata(regency, log, msg.source).await;
            }
            ReplicaMessage::Sync(regency, logs) => {
                self.handle_sync(regency, logs, msg.source).await;
            }
        }
    }

    async fn handle_stop(
        &mut self, reg: RegencyNumber, requests: RequestsById, replica: ReplicaAddr,
    ) {
        match self.regency.add_stop_vote(reg, replica, requests, &self.last_sequence) {
            Err(StopError::OutOfSync) => {
                let expected = self.regency.next();
                log::warn!("Invalid Stop from {replica}: got regency {reg}, expected {expected}");
                return;
            }
            Ok(StopQuorum::NotReached) => return,
            // TODO Remove duplicate code without upsetting the borrow checker
            Ok(StopQuorum::GreaterThanF(m_prime)) => {
                self.start_regency_change(&m_prime).await;
                self.to_order.extend(m_prime);
                return;
            }
            Ok(StopQuorum::GreaterThan2F(m_prime)) => {
                self.start_regency_change(&m_prime).await;
                self.to_order.extend(m_prime);
            }
        }
        // Elected a new leader
        for request_id in self.to_order.keys() {
            self.timer.start_first(*request_id).await;
        }
        if let Some(data) = serialize(&ReplicaMessage::StopData(reg, self.decision_log.clone())) {
            let _ =
                self.replica_front.0.send(self.leader_addr(), &self.config.hostname, data).await;
        }
    }

    async fn handle_stopdata(
        &mut self, regency: RegencyNumber, log: DecisionLog, replica: ReplicaAddr,
    ) {
        let to_sync = match self.regency.add_stopdata_log_if_valid(regency, log, replica, |l| {
            l.has_no_gaps() && l.all_valid(|r| self.trust.public_key(r))
        }) {
            Err(StopDataError::OutOfSync) => {
                log::warn!("Invalid StopData from {replica}: regency {regency} is not current");
                return;
            }
            Err(StopDataError::WrongLeader) => {
                log::warn!("Invalid StopData from {replica}: this is not the current leader");
                return;
            }
            Err(StopDataError::InvalidLog) => {
                log::warn!("Invalid StopData from {replica}: log is not valid");
                return;
            }
            Ok(None) => return,
            Ok(Some(res)) => res,
        };
        if let Some(sync_msg) = serialize(&ReplicaMessage::Sync(regency, to_sync)) {
            let _ = self
                .replica_front
                .0
                .broadcast(self.trust.endpoints(), &self.config.hostname, sync_msg)
                .await;
        }
    }

    async fn handle_sync(
        &mut self, regency: RegencyNumber, logs: HashMap<ReplicaAddr, DecisionLog>,
        replica: ReplicaAddr,
    ) {
        if replica != self.leader_addr() {
            log::warn!("Invalid Sync from {}: expected leader is {}", replica, self.leader_addr());
            return;
        }

        let mut largest_sync = match self.regency.check_sync_logs(regency, logs, |l| {
            l.has_no_gaps() && l.all_valid(|r| self.trust.public_key(r))
        }) {
            Err(SyncError::OutOfSync) => {
                log::warn!("Invalid Sync from {replica}: regency {regency} does not need syncing");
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
                self.consensus.0.timeout(i, &self.leader_addr());
            }
            _ => self.current_instance = None,
        }

        log::info!("Ending synchronization phase");
        self.try_propose();
    }

    fn leader_addr(&self) -> ReplicaAddr {
        self.trust.endpoint(self.regency.current_leader_id()).unwrap()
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
    use std::{
        collections::HashMap,
        error::Error,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use ed25519_dalek::pkcs8::DecodePrivateKey;
    use rcgen::KeyPair;
    use serde::Serialize;
    use tokio::{
        sync::{mpsc, oneshot},
        time::timeout,
    };

    use crate::{
        node::{
            config::{Config, ConfigBuilder},
            decision::{Decision, DecisionLog},
            regency::RegencyNumber,
            replica::{Replica, ReplicaMessage},
            state::MockState,
        },
        p2p::peer::{MessageWithSource, MockPeer},
        trust::{PrivateKey, PublicKey},
        types::{ClientAddr, FairnessPredicate, ReplicaAddr, ReplicaId, Reply, Request},
        vpconsensus::MockVPConsensus,
    };

    const REPLICA_ID_COUNT: usize = 4;
    const CLIENT_ID: SocketAddr = ClientAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6000);

    const DEFAULT_ASSERT_WAIT: Duration = Duration::from_millis(200);
    const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(100);
    const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
    const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;

    #[tokio::test]
    async fn full_sync_phase() {
        const MY_ID: ReplicaId = 1;
        let mut fixture = Fixture::new(MY_ID, REPLICA_ID_COUNT, default_config());

        // Executed once upon reaching the second Stop quorum
        fixture.replica.replica_front.0.expect_send().return_once(|_, _, _| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        // Executed once upon reaching the StopData quorum
        fixture.replica.replica_front.0.expect_broadcast().return_once(|_, _, _| vec![]);
        // VP-Decide executed once at the end
        fixture.replica.client_front.0.expect_send().return_once(|_, _, _| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            fixture.repl_to_repl.send(make_message(stop, *source)).await.unwrap();
        }
        // Send 3 StopData messages to reach the n-f quorum
        for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let stopdata = ReplicaMessage::StopData(next_regency, DecisionLog::new());
            fixture.repl_to_repl.send(make_message(stopdata, *source)).await.unwrap();
        }

        let mut log = DecisionLog::new();
        log.insert(Decision::new(MY_ID, vec![], 1, &fixture.signer));
        for (_, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let mut logs = HashMap::new();
            logs.insert(fixture.replica_ids[MY_ID].0, log.clone());
            let sync = ReplicaMessage::Sync(next_regency, logs);
            let leader = fixture.replica_ids[MY_ID].0;
            fixture.repl_to_repl.send(make_message(sync, leader)).await.unwrap();
        }

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_sync_if_regency_num_is_wrong_or_logs_are_invalid() {
        const MY_ID: ReplicaId = 1;
        let mut fixture = Fixture::new(MY_ID, REPLICA_ID_COUNT, default_config());

        // Executed once upon reaching the Stop quorum
        fixture.replica.replica_front.0.expect_send().return_once(|_, _, _| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        // Executed once upon reaching the StopData quorum
        fixture.replica.replica_front.0.expect_broadcast().return_once(|_, _, _| vec![]);
        // VP-Decide should never be triggered if Sync gets rejected
        fixture.replica.client_front.0.expect_send().never();
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();
        let send_sync = async |regency: RegencyNumber, leader: ReplicaAddr, log: DecisionLog| {
            for (_, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
                let mut logs = HashMap::new();
                logs.insert(fixture.replica_ids[MY_ID].0, log.clone());
                let sync = ReplicaMessage::Sync(regency, logs);
                fixture.repl_to_repl.send(make_message(sync, leader)).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            fixture.repl_to_repl.send(make_message(stop, *source)).await.unwrap();
        }
        // Send 3 StopData messages to reach the n-f quorum
        for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let stopdata = ReplicaMessage::StopData(next_regency, DecisionLog::new());
            fixture.repl_to_repl.send(make_message(stopdata, *source)).await.unwrap();
        }

        // Wrong regency number
        let wrong_reg = 0;
        send_sync(wrong_reg, fixture.replica_ids[MY_ID].0, DecisionLog::new()).await;
        // Wrong leader
        let leader = fixture.replica_ids[0].0;
        send_sync(next_regency, leader, DecisionLog::new()).await;
        // Malformed logs
        let signer = fixture.signer;
        let mut log = DecisionLog::new();
        log.insert(Decision::new(MY_ID, vec![], 1, &signer));
        log.insert(Decision::new(MY_ID, vec![], 3, &signer));
        send_sync(next_regency, fixture.replica_ids[MY_ID].0, log).await;

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_log_is_invalid() {
        // Proper leader
        const MY_ID: ReplicaId = 1;
        let mut fixture = Fixture::new(MY_ID, REPLICA_ID_COUNT, default_config());
        let signer = fixture.signer;

        // Executed once upon reaching the quorum
        fixture.replica.replica_front.0.expect_send().return_once(|_, _, _| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        // Should never be executed when rejecting StopData
        fixture.replica.replica_front.0.expect_broadcast().never();
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();
        let send_stopdata = async |log: DecisionLog| {
            // Send 3 StopData messages to ensure that the malformed logs do not count
            // towards the StopData quorum
            for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
                let stopdata = ReplicaMessage::StopData(next_regency, log.clone());
                fixture.repl_to_repl.send(make_message(stopdata, *source)).await.unwrap();
            }
        };

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            fixture.repl_to_repl.send(make_message(stop, *source)).await.unwrap();
        }

        // Send 3 logs missing a consensus instance
        let mut log = DecisionLog::new();
        log.insert(Decision::new(MY_ID, vec![], 1, &signer));
        log.insert(Decision::new(MY_ID, vec![], 3, &signer));
        send_stopdata(log).await;
        // Send 3 logs containing a decision signed with the wrong key
        let wrong_key = generate_pair().unwrap().0;
        let mut log = DecisionLog::new();
        log.insert(Decision::new(MY_ID, vec![], 1, &wrong_key));
        send_stopdata(log).await;

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_regency_number_is_wrong() {
        // Proper leader
        const MY_ID: ReplicaId = 1;
        let mut fixture = Fixture::new(MY_ID, REPLICA_ID_COUNT, default_config());

        // Executed once upon reaching the quorum
        fixture.replica.replica_front.0.expect_send().return_once(|_, _, _| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        // Should never be executed when rejecting StopData
        fixture.replica.replica_front.0.expect_broadcast().never();
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            fixture.repl_to_repl.send(make_message(stop, *source)).await.unwrap();
        }
        // Correct leader, but wrong regency number.
        // Send 3 StopData messages to ensure that the malformed messages do not count
        // towards the StopData quorum
        let wrong_regency = 0;
        for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let stopdata = ReplicaMessage::StopData(wrong_regency, DecisionLog::new());
            fixture.repl_to_repl.send(make_message(stopdata, *source)).await.unwrap();
        }

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stopdata_if_sent_to_the_wrong_leader() {
        const MY_ID: ReplicaId = 0;
        const EXPECTED_NEXT: ReplicaId = 1;
        let mut fixture = Fixture::new(MY_ID, REPLICA_ID_COUNT, default_config());
        let source = fixture.replica_ids[MY_ID].0;

        // Executed once upon reaching the quorum
        fixture.replica.replica_front.0.expect_send().return_once(|_, _, _| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        // Should never be executed when rejecting StopData
        fixture.replica.replica_front.0.expect_broadcast().never();
        let _ = fixture.replica.regency.start_change();
        // Replica 1 is expected to be the new leader
        let next_regency = fixture.replica.regency.next();
        assert_eq!(next_regency, EXPECTED_NEXT);

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            fixture.repl_to_repl.send(make_message(stop, *source)).await.unwrap();
        }
        // Send StopData to the wrong leader
        let stopdata = ReplicaMessage::StopData(next_regency, DecisionLog::new());
        fixture.repl_to_repl.send(make_message(stopdata, source)).await.unwrap();

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn advance_regency_after_receiving_2f_plus_1_stop_messages() {
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, default_config());
        let expected_leader_addr = fixture.replica_ids[1].0;

        fixture.replica.replica_front.0.expect_send().return_once(move |leader_addr, _, msg| {
            assert_eq!(leader_addr, expected_leader_addr);
            let msg = serde_bare::from_slice::<ReplicaMessage>(&msg).expect("Wrong type");
            match msg {
                ReplicaMessage::StopData(leader_idx, _) => {
                    assert_eq!(leader_idx, 1, "Wrong proposed leader");
                    log::info!("Regency change occurred");
                }
                _ => panic!("Should not be reachable"),
            }

            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.start_change();
        let next_regency = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_ids.iter().take(REPLICA_ID_COUNT - 1) {
            let stop = ReplicaMessage::Stop(next_regency, HashMap::default());
            fixture.repl_to_repl.send(make_message(stop, *source)).await.unwrap();
        }

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn reject_stop_msg_if_duplicate() {
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, default_config());

        fixture.replica.replica_front.0.expect_send().never();
        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.start_change();
        let next_reg = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages with the same replica as the source
        let source = fixture.replica_ids[1].0;
        for _ in 0..REPLICA_ID_COUNT - 1 {
            let stop = ReplicaMessage::Stop(next_reg, HashMap::default());
            fixture.repl_to_repl.send(make_message(stop, source)).await.unwrap();
        }

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn do_not_propose_while_synchronizing() {
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, default_config());

        fixture.replica.replica_front.0.expect_broadcast().never();
        fixture.replica.consensus.0.expect_propose().never();
        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.start_change();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(1, vec![]);
        fixture.client_to_repl.send(make_message(request, CLIENT_ID)).await.unwrap();

        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_second_timeout_and_start_regency_change() {
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(10);
        const ASSERT_WAIT: Duration = Duration::from_millis(100);

        let config = ConfigBuilder::new()
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, config);

        fixture.replica.replica_front.0.expect_broadcast().returning(|_, _, msg| {
            let msg = serde_bare::from_slice::<ReplicaMessage>(&msg).expect("Wrong type");
            match msg {
                ReplicaMessage::Forwarded(_) => log::info!("Broadcasting Forwarded"),
                ReplicaMessage::Stop(regency, requests) => {
                    log::info!("Broadcasting Stop");
                    assert_eq!(regency, 1, "Regency number mismatch");
                    assert_eq!(requests.len(), 1, "Requests count mismatch");
                    assert!(requests.iter().last().unwrap().1.1 == CLIENT_ID, "Source mismatch");
                }
                _ => panic!("Should not be reachable"),
            }
            vec![]
        });
        fixture.replica.consensus.0.expect_propose().return_once(|_, _, _| {});
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(1, vec![]);
        fixture.client_to_repl.send(make_message(request, CLIENT_ID)).await.unwrap();

        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn correctly_handle_forwarded_requests() {
        // Don't let the first timeout trigger
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const ASSERT_WAIT: Duration = Duration::from_millis(50);

        let config = ConfigBuilder::new()
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, config);

        fixture.replica.consensus.0.expect_propose().return_once(move |_, _, batch| {
            let (request, client_id) = &batch[0];
            log::info!("VP-Propose on request with seq {}", request.sequence);
            assert_eq!(request.sequence, 1);
            assert_eq!(*client_id, CLIENT_ID);
        });
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let forwarded = ReplicaMessage::Forwarded(vec![(Request::new(1, vec![]), CLIENT_ID)]);
        let source = fixture.replica_ids[1].0;
        fixture.repl_to_repl.send(make_message(forwarded, source)).await.unwrap();

        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_first_timeout() {
        // Wait just enough so as to trigger the first timeout, but not the second
        const ASSERT_WAIT: Duration =
            Duration::from_millis(DEFAULT_REQUEST_TIMEOUT.as_millis() as u64 + 10);

        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, default_config());

        fixture.replica.consensus.0.expect_propose().return_once(|_, _, _| {});
        fixture.replica.replica_front.0.expect_broadcast().return_once(|_, _, msg| {
            let forwarded = serde_bare::from_slice::<ReplicaMessage>(&msg).expect("Wrong type");
            let ReplicaMessage::Forwarded(_) = forwarded else {
                panic!("Wrong variant");
            };
            vec![]
        });
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(1, vec![]);
        fixture.client_to_repl.send(make_message(request, CLIENT_ID)).await.unwrap();

        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn full_normal_phase() {
        const START_VALUE: u32 = 0;
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(100);

        let config = ConfigBuilder::new()
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, config);
        let mut mock_sequence = mockall::Sequence::new();

        let cons_to_repl = fixture.cons_to_repl.clone();
        let key = fixture.signer.clone();
        fixture.replica.consensus.0.expect_propose().in_sequence(&mut mock_sequence).return_once(
            move |_, _, batch| {
                log::info!("VP-Consensus sends its decision to the replica");
                let request = batch[0].clone();
                tokio::spawn(async move {
                    let _ = cons_to_repl.send(Decision::new(0, vec![request], 1, &key)).await;
                });
            },
        );

        fixture.replica.state.expect_execute().in_sequence(&mut mock_sequence).return_once(|cmd| {
            log::info!("Replica executes the command");
            let number = serde_bare::from_slice::<u32>(cmd).unwrap();
            serde_bare::to_vec(&(number + 1)).unwrap()
        });

        let (tx, mut rx) = mpsc::channel(1);
        fixture.replica.client_front.0.expect_send().in_sequence(&mut mock_sequence).return_once(
            move |_, _, msg| {
                log::info!("Client receives a reply from the replica");
                let reply = serde_bare::from_slice::<Reply>(&msg).unwrap();
                let res = serde_bare::from_slice::<u32>(&reply.result).unwrap();
                tokio::spawn(async move {
                    let _ = tx.send(res).await;
                });

                let (_, rx) = oneshot::channel();
                Ok(rx)
            },
        );

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let n = serde_bare::to_vec(&START_VALUE).unwrap();
        let request = Request::new(1, n);
        fixture.client_to_repl.send(make_message(request, CLIENT_ID)).await.unwrap();
        tokio::task::yield_now().await;

        let answer = timeout(REQUEST_TIMEOUT, rx.recv()).await.unwrap().unwrap();
        assert_eq!(answer, START_VALUE + 1);
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn discard_empty_batch() {
        // max_batch = 0
        let config = ConfigBuilder::new().fairness_predicate(mock_fair(0)).build().unwrap();
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, config);

        fixture.replica.consensus.0.expect_propose().never();
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(1, vec![]);
        fixture.client_to_repl.send(make_message(request, CLIENT_ID)).await.unwrap();

        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn propose_correctly_selected_batch() {
        // Don't let the first timeout trigger
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
        const ASSERT_WAIT: Duration = Duration::from_millis(50);

        let config = ConfigBuilder::new()
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, config);

        fixture.replica.consensus.0.expect_propose().return_once(|seq, _, batch| {
            assert!(!batch.is_empty());
            assert_eq!(batch[0].1, CLIENT_ID);
            assert_eq!(seq, 1);
        });
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let request = Request::new(1, vec![]);
        fixture.client_to_repl.send(make_message(request, CLIENT_ID)).await.unwrap();

        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn ignore_request_with_unexpected_seq_number() {
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, default_config());

        fixture.replica.consensus.0.expect_propose().never();
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let wrong_seq = 10;
        let request = Request::new(wrong_seq, vec![]);
        fixture.client_to_repl.send(make_message(request, CLIENT_ID)).await.unwrap();

        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn ignore_client_message_if_it_is_not_a_request() {
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, default_config());

        fixture.replica.consensus.0.expect_propose().never();
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let wrong_req_format = Vec::new();
        fixture
            .client_to_repl
            .send(MessageWithSource { data: wrong_req_format, source: CLIENT_ID })
            .await
            .unwrap();

        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    struct Fixture {
        replica: Replica<MockState, MockPeer, MockVPConsensus>,
        signer: PrivateKey,
        replica_ids: Vec<(ReplicaAddr, PublicKey)>,
        client_to_repl: mpsc::Sender<MessageWithSource>,
        repl_to_repl: mpsc::Sender<MessageWithSource>,
        cons_to_repl: mpsc::Sender<Decision>,
    }

    impl Fixture {
        fn new(id: ReplicaId, replica_count: usize, config: Config) -> Self {
            const CHANNEL_SIZE: usize = 32;
            assert!(id < replica_count);

            let _ = env_logger::builder()
                .filter_level(log::LevelFilter::Trace)
                .is_test(true)
                .try_init();

            let key_pairs = generate_signer_verifier_pairs(replica_count);
            let signer = key_pairs[id].0.clone();
            let replica_ids: Vec<_> = (0..replica_count)
                .map(|i| {
                    (
                        ReplicaAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000 + i as u16),
                        key_pairs[i].1,
                    )
                })
                .collect();

            let (client_to_repl, client_from_repl) = mpsc::channel(CHANNEL_SIZE);
            let (repl_to_repl, repl_from_repl) = mpsc::channel(CHANNEL_SIZE);
            let (cons_to_repl, cons_from_repl) = mpsc::channel(CHANNEL_SIZE);
            Fixture {
                replica: Replica::new(
                    id,
                    replica_ids.clone(),
                    config,
                    MockState::new(),
                    (MockPeer::new(), client_from_repl),
                    (MockPeer::new(), repl_from_repl),
                    (MockVPConsensus::new(), cons_from_repl),
                ),
                signer,
                replica_ids,
                client_to_repl,
                repl_to_repl,
                cons_to_repl,
            }
        }
    }

    fn default_config() -> Config {
        ConfigBuilder::new()
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .hostname("localhost")
            .build()
            .unwrap()
    }

    fn mock_fair(max_batch: usize) -> Box<FairnessPredicate> {
        Box::new(move |to_order| to_order.iter().take(max_batch).copied().collect())
    }

    fn make_message<T: Serialize>(kind: T, source: ReplicaAddr) -> MessageWithSource {
        MessageWithSource { data: serde_bare::to_vec(&kind).unwrap(), source }
    }

    async fn assert_task_does_not_panic(handle: tokio::task::JoinHandle<()>, wait: Duration) {
        tokio::time::sleep(wait).await;
        handle.abort();
        match handle.await {
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            _ => (),
        }
    }

    fn generate_signer_verifier_pairs(count: usize) -> Vec<(PrivateKey, PublicKey)> {
        (0..count).map(|_| generate_pair().unwrap()).collect()
    }

    fn generate_pair() -> Result<(PrivateKey, PublicKey), Box<dyn Error>> {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let signing_key = ed25519_dalek::SigningKey::from_pkcs8_der(&key_pair.serialize_der())?;
        let verifying_key = signing_key.verifying_key();
        Ok((signing_key, verifying_key))
    }
}
