use std::{collections::HashMap, net::SocketAddr};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{
    node::config::Config,
    node::decision::{Decision, DecisionLog, MacKey},
    node::regency::{Quorum, Regency, RegencyError, RegencyManager},
    node::state::State,
    node::timeout::TimeoutManager,
    p2p::peer::{MessageWithSource, Peer},
    types::{
        ClientId, ConsensusInstance, ReplicaId, Reply, Request, RequestId, RequestsById, Sequence,
    },
    vpconsensus::VPConsensus,
};

#[derive(Serialize, Deserialize)]
enum ReplicaMessage {
    Forwarded(Vec<(Request, ClientId)>),
    Stop(usize, RequestsById),
    StopData(Regency, DecisionLog),
    Sync,
}

pub struct Replica<TState: State, TPeer: Peer, TCons: VPConsensus> {
    idx: usize,
    replicas: Vec<(ReplicaId, MacKey)>,
    config: Config,
    state: TState,
    client_front: (TPeer, mpsc::Receiver<MessageWithSource>),
    replica_front: (TPeer, mpsc::Receiver<MessageWithSource>),
    consensus: (TCons, mpsc::Receiver<Decision>),
    regency: RegencyManager,
    to_order: RequestsById,
    last_sequence: HashMap<ClientId, Sequence>,
    timer: TimeoutManager,
    decision_log: DecisionLog,
    decided: Vec<Decision>,
    current_instance: Option<ConsensusInstance>,
}

impl<TState: State, TPeer: Peer, TCons: VPConsensus> Replica<TState, TPeer, TCons> {
    pub fn new(
        idx: usize, replicas: Vec<(ReplicaId, MacKey)>, config: Config, state: TState,
        client_front: (TPeer, mpsc::Receiver<MessageWithSource>),
        replica_front: (TPeer, mpsc::Receiver<MessageWithSource>),
        consensus: (TCons, mpsc::Receiver<Decision>),
    ) -> Self {
        let regency = RegencyManager::new(replicas.len());
        let timer = TimeoutManager::new(config.timeout_buffer_size, config.request_timeout);
        Self {
            idx,
            replicas,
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
            decided: Vec::default(),
            current_instance: None,
        }
    }

    /// Listens to incoming messages from clients and other replicas.
    /// It is meant to be executed as an async task via [`tokio::spawn`].
    pub async fn listen(&mut self) {
        let bufsize = self.config.timeout_buffer_size;
        let mut first_timeouts = Vec::with_capacity(bufsize);
        let mut second_timeouts = Vec::with_capacity(bufsize);
        loop {
            tokio::select! {
                Some(msg) = self.client_front.1.recv() => {
                    let Ok(request) = serde_bare::from_slice::<Request>(&msg.data) else {
                        log::error!("Failed to deserialize request from client {}", msg.source);
                        continue;
                    };
                    self.handle_request(request, msg.source).await;
                },
                Some(msg) = self.replica_front.1.recv() => self.handle_replica_message(msg).await,
                Some(decision) = self.consensus.1.recv() => self.handle_decision(decision).await,
                _ = self.timer.rx_first_timeout.recv_many(&mut first_timeouts, bufsize) =>
                    self.handle_first_timeouts(&mut first_timeouts).await,
                _ = self.timer.rx_second_timeout.recv_many(&mut second_timeouts, bufsize) =>
                    self.handle_second_timeouts(&mut second_timeouts).await,
            }
        }
    }

    async fn handle_request(&mut self, request: Request, client_id: ClientId) {
        let expected_sequence = self.last_sequence.get(&client_id).unwrap_or(&0) + 1;
        if expected_sequence != request.sequence {
            log::warn!(
                "Request from {} with sequence {}, expected sequence {}",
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
        if self.regency.is_syncing() {
            log::info!("Synchronization in progress: VP-Propose not called");
        } else {
            self.timer.start_first(request_id).await;
            self.try_propose();
        }
    }

    fn try_propose(&mut self) {
        if self.to_order.is_empty() || self.current_instance.is_some() {
            return;
        }
        let batch = (self.config.fairness_predicate)(&self.to_order.values().collect());
        if batch.is_empty() {
            log::error!("Selected an empty batch while there are still pending requests");
            return;
        }
        log::info!("Proposing batch of {} request(s)", batch.len());
        self.current_instance = Some(self.decision_log.highest_instance() + 1);
        self.consensus.0.propose(self.current_instance.unwrap(), &self.leader(), &batch);
    }

    async fn handle_decision(&mut self, decision: Decision) {
        if self.regency.is_syncing() {
            self.decided.push(decision);
            return;
        }
        match self.current_instance {
            Some(i) if i == decision.instance => self.current_instance = None,
            _ => (),
        }
        self.timer.cancel_all(decision.value.iter().map(|r| &r.0.id).collect()).await;
        for (request, client_id) in &decision.value {
            let Some(_) = self.to_order.remove(&request.id) else {
                // This should never happen
                log::error!("Decided request missing from ToOrder (sequence {})", request.sequence);
                continue;
            };
            let result = self.state.execute(&request.command);
            let reply = serde_bare::to_vec(&Reply { sequence: request.sequence, result }).unwrap();
            let _ = self.client_front.0.send(*client_id, reply).await;
        }
        self.decision_log.underlying_mut().insert(decision.instance, decision);
    }

    async fn handle_first_timeouts(&mut self, timeouts: &mut Vec<RequestId>) {
        if timeouts.is_empty() {
            log::warn!("Called handle_first_timeouts with no timeouts to process.");
            return;
        }
        let to_forward = timeouts.iter().map(|id| self.to_order[id].clone()).collect();
        let Ok(msg) = serde_bare::to_vec(&ReplicaMessage::Forwarded(to_forward)) else {
            log::error!("Failed to serialize ReplicaMessage::Forwarded");
            return;
        };
        let _ = self.replica_front.0.broadcast(msg).await;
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

    async fn start_regency_change(&mut self, timed_out: &RequestsById) {
        if self.regency.start_syncing().is_err() {
            return;
        }
        self.timer.cancel_all(self.to_order.keys().collect()).await;
        let stop_message = ReplicaMessage::Stop(self.regency.next(), timed_out.clone());
        let Ok(stop_message) = serde_bare::to_vec(&stop_message) else {
            log::error!("Failed to serialize ReplicaMessage::Stop");
            return;
        };
        let _ = self.replica_front.0.broadcast(stop_message).await;
    }

    async fn handle_replica_message(&mut self, msg: MessageWithSource) {
        let replica = msg.source;
        let Ok(deserialized) = serde_bare::from_slice::<ReplicaMessage>(&msg.data) else {
            log::error!("Failed to deserialize message from replica {}", msg.source);
            return;
        };

        match deserialized {
            ReplicaMessage::Forwarded(requests) => {
                log::info!("{} forwarded request(s) from {}", requests.len(), replica);
                for request in requests {
                    self.handle_request(request.0, request.1).await;
                }
            }
            ReplicaMessage::Stop(reg, requests) => {
                match self.regency.add_vote(reg, replica, requests, &self.last_sequence) {
                    Err(RegencyError::OutOfSyncNumber) => {
                        log::warn!(
                            "Out of sync regency vote from replica {} (got {}, expected {})",
                            replica,
                            reg,
                            self.regency.next(),
                        );
                        return;
                    }
                    Err(_) | Ok(Quorum::NotReached) => return,
                    // TODO Remove duplicate code without upsetting the borrow checker
                    Ok(Quorum::GreaterThanF(m_prime)) => {
                        self.start_regency_change(&m_prime).await;
                        self.to_order.extend(m_prime);
                        return;
                    }
                    Ok(Quorum::GreaterThan2F(m_prime)) => {
                        self.start_regency_change(&m_prime).await;
                        self.to_order.extend(m_prime);
                    }
                }
                // Elected a new leader
                for request_id in self.to_order.keys() {
                    self.timer.start_first(*request_id).await;
                }
                let stop_data = ReplicaMessage::StopData(reg, self.decision_log.clone());
                let stop_data = serde_bare::to_vec(&stop_data).unwrap();
                let _ = self.replica_front.0.send(self.leader(), stop_data).await;
            }
            ReplicaMessage::StopData(regency, log) => {
                if !self.is_leader() {
                    return;
                }
                if log.has_no_gaps() && log.all_decisions_are_valid(&self.replicas) {
                    // TODO
                }
            }
            ReplicaMessage::Sync => todo!(),
        }
    }

    fn leader(&self) -> SocketAddr {
        self.replicas[self.regency.leader_idx()].0
    }

    fn is_leader(&self) -> bool {
        self.regency.leader_idx() == self.idx
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use tokio::{
        sync::{mpsc, oneshot},
        time::timeout,
    };

    use crate::{
        node::config::{Config, ConfigBuilder},
        node::decision::{Decision, MacKey},
        node::replica::{Replica, ReplicaMessage},
        node::state::MockState,
        p2p::peer::{MessageWithSource, MockPeer},
        types::{ClientId, FairnessPredicate, ReplicaId, Reply, Request},
        vpconsensus::MockVPConsensus,
    };

    const REPLICA_ID_COUNT: usize = 4;
    const CLIENT_ID: SocketAddr = ClientId::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6000);

    const DEFAULT_ASSERT_WAIT: Duration = Duration::from_millis(200);
    const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(100);
    const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
    const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;

    // TODO Turn this into an integration test using QuicPeer and 4 actual replicas
    #[tokio::test]
    async fn advance_regency_with_4_replicas() {
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, default_config());
        let expected_leader_addr = fixture.replica_ids[1].0;

        fixture.replica.replica_front.0.expect_send().return_once(move |leader_addr, msg| {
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
        let _ = fixture.replica.regency.start_syncing();
        let next_reg = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages to reach the 2f+1 quorum
        for (source, _) in fixture.replica_ids.iter().take(3) {
            let stop_message = ReplicaMessage::Stop(next_reg, HashMap::default());
            let data = serde_bare::to_vec(&stop_message).unwrap();
            fixture.repl_to_repl.send(MessageWithSource { data, source: *source }).await.unwrap();
        }

        tokio::task::yield_now().await;
        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn ignore_duplicate_regency_votes() {
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, default_config());

        fixture.replica.replica_front.0.expect_send().never();
        // Go straight to the synchronization phase
        let _ = fixture.replica.regency.start_syncing();
        let next_reg = fixture.replica.regency.next();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        // Send 3 Stop messages with the same replica as the source
        let stop_message = ReplicaMessage::Stop(next_reg, HashMap::default());
        let data = serde_bare::to_vec(&stop_message).unwrap();
        let source = fixture.replica_ids[1].0;
        for _ in 0..REPLICA_ID_COUNT - 1 {
            let data = data.clone();
            fixture.repl_to_repl.send(MessageWithSource { data, source }).await.unwrap();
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
        let _ = fixture.replica.regency.start_syncing();

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let data = serde_bare::to_vec(&Request::new(1, vec![])).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();

        assert_task_does_not_panic(task, DEFAULT_ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_second_timeout_and_broadcast_stop() {
        const REQUEST_TIMEOUT: Duration = Duration::from_millis(10);
        const ASSERT_WAIT: Duration = Duration::from_millis(100);

        let config = ConfigBuilder::new()
            .request_timeout(REQUEST_TIMEOUT)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap();
        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, config);

        fixture.replica.replica_front.0.expect_broadcast().returning(|msg| {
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

            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        fixture.replica.consensus.0.expect_propose().return_once(|_, _, _| {});
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let data = serde_bare::to_vec(&Request::new(1, vec![])).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();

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

        let requests = vec![(Request::new(1, vec![]), CLIENT_ID)];
        let data = serde_bare::to_vec(&ReplicaMessage::Forwarded(requests)).unwrap();
        let source = fixture.replica_ids[1].0;
        fixture.repl_to_repl.send(MessageWithSource { data, source }).await.unwrap();

        assert_task_does_not_panic(task, ASSERT_WAIT).await;
    }

    #[tokio::test]
    async fn trigger_first_timeout() {
        // Wait just enough so as to trigger the first timeout, but not the second
        const ASSERT_WAIT: Duration =
            Duration::from_millis(DEFAULT_REQUEST_TIMEOUT.as_millis() as u64 + 10);

        let mut fixture = Fixture::new(0, REPLICA_ID_COUNT, default_config());

        fixture.replica.consensus.0.expect_propose().return_once(|_, _, _| {});
        fixture.replica.replica_front.0.expect_broadcast().return_once(|msg| {
            let forwarded = serde_bare::from_slice::<ReplicaMessage>(&msg).expect("Wrong type");
            let ReplicaMessage::Forwarded(_) = forwarded else {
                panic!("Wrong variant");
            };

            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let data = serde_bare::to_vec(&Request::new(1, vec![])).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();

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
        let key = fixture.replica_ids[fixture.replica.idx].1.clone();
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
            move |_, msg| {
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
        let data = serde_bare::to_vec(&Request::new(1, n)).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();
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

        let data = serde_bare::to_vec(&Request::new(1, vec![])).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();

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

        let data = serde_bare::to_vec(&Request::new(1, vec![])).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();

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
        let data = serde_bare::to_vec(&Request::new(wrong_seq, vec![])).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();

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
        replica_ids: Vec<(ReplicaId, MacKey)>,
        client_to_repl: mpsc::Sender<MessageWithSource>,
        repl_to_repl: mpsc::Sender<MessageWithSource>,
        cons_to_repl: mpsc::Sender<Decision>,
    }

    impl Fixture {
        fn new(idx: usize, replica_count: usize, config: Config) -> Self {
            const CHANNEL_SIZE: usize = 32;
            let _ = env_logger::builder()
                .filter_level(log::LevelFilter::Trace)
                .is_test(true)
                .try_init();

            let replica_ids: Vec<(ReplicaId, MacKey)> = (0..replica_count)
                .map(|i| {
                    (
                        ReplicaId::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000 + i as u16),
                        i.to_be_bytes().to_vec(),
                    )
                })
                .collect();

            let (client_to_repl, client_from_repl) = mpsc::channel(CHANNEL_SIZE);
            let (repl_to_repl, repl_from_repl) = mpsc::channel(CHANNEL_SIZE);
            let (cons_to_repl, cons_from_repl) = mpsc::channel(CHANNEL_SIZE);
            Fixture {
                replica: Replica::new(
                    idx,
                    replica_ids.clone(),
                    config,
                    MockState::new(),
                    (MockPeer::new(), client_from_repl),
                    (MockPeer::new(), repl_from_repl),
                    (MockVPConsensus::new(), cons_from_repl),
                ),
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
            .build()
            .unwrap()
    }

    fn mock_fair(max_batch: usize) -> Box<FairnessPredicate> {
        Box::new(move |to_order| to_order.iter().take(max_batch).copied().collect())
    }

    async fn assert_task_does_not_panic(handle: tokio::task::JoinHandle<()>, wait: Duration) {
        tokio::time::sleep(wait).await;
        handle.abort();
        match handle.await {
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            _ => (),
        }
    }
}
