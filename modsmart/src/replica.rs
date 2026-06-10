use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{
    p2p::peer::{MessageWithSource, Peer},
    state::State,
    timeout::TimeoutTracker,
    types::{
        ClientId, ConsensusInstance, FairnessPredicate, ReplicaId, Reply, Request, RequestId,
        Sequence,
    },
    vpconsensus::{Decision, VPConsensus},
};

// TODO Make these configurable
const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
const TIMEOUT_BUFFER_SIZE: usize = 256;

type Regency = usize;

#[derive(Serialize, Deserialize)]
enum ReplicaMessage {
    Forwarded(Vec<(Request, ClientId)>),
    Stop,
    StopData,
    Sync,
}

pub struct Replica<TState: State, TPeer: Peer, TCons: VPConsensus> {
    replicas: Vec<ReplicaId>,
    state: TState,
    client_front: (TPeer, mpsc::Receiver<MessageWithSource>),
    replica_front: (TPeer, mpsc::Receiver<MessageWithSource>),
    consensus: (TCons, mpsc::Receiver<Decision>),
    fairness_predicate: Box<FairnessPredicate>,
    regency: Regency,
    to_order: HashMap<RequestId, (Request, ClientId)>,
    last_sequence: HashMap<ClientId, Sequence>,
    timeout_tracker: TimeoutTracker,
    pending_decisions: Vec<Decision>,
    decision_log: BTreeMap<ConsensusInstance, Decision>,
    current_instance: Option<ConsensusInstance>,
    stopped: bool,
}

impl<TState: State, TPeer: Peer, TCons: VPConsensus> Replica<TState, TPeer, TCons> {
    pub fn new(
        replicas: Vec<ReplicaId>, state: TState,
        client_front: (TPeer, mpsc::Receiver<MessageWithSource>),
        replica_front: (TPeer, mpsc::Receiver<MessageWithSource>),
        consensus: (TCons, mpsc::Receiver<Decision>), fairness_predicate: Box<FairnessPredicate>,
    ) -> Self {
        Self {
            replicas,
            state,
            client_front,
            replica_front,
            consensus,
            fairness_predicate,
            regency: Regency::default(),
            to_order: HashMap::default(),
            last_sequence: HashMap::default(),
            timeout_tracker: TimeoutTracker::new(TIMEOUT_BUFFER_SIZE),
            pending_decisions: Vec::default(),
            decision_log: BTreeMap::default(),
            current_instance: None,
            stopped: false,
        }
    }

    /// Listens to incoming messages from clients and other replicas.
    /// It is meant to be executed as an async task via [`tokio::spawn`].
    pub async fn listen(&mut self) {
        let mut first_timeouts = Vec::with_capacity(TIMEOUT_BUFFER_SIZE);
        let mut second_timeouts = Vec::with_capacity(TIMEOUT_BUFFER_SIZE);
        loop {
            tokio::select! {
                Some(msg) = self.client_front.1.recv() => {
                    let Ok(request) = serde_bare::from_slice::<Request>(&msg.data) else {
                        log::error!("Failed to deserialize request from client {}", msg.source);
                        continue;
                    };
                    self.handle_request(&request, msg.source).await;
                },
                Some(msg) = self.replica_front.1.recv() => {
                    let Ok(replica_msg) = serde_bare::from_slice::<ReplicaMessage>(&msg.data) else {
                        log::error!("Failed to deserialize message from replica {}", msg.source);
                        continue;
                    };
                    self.handle_replica_message(&replica_msg, msg.source).await;
                },
                Some(decision) = self.consensus.1.recv() => {
                    if self.stopped {
                        self.pending_decisions.push(decision);
                        continue;
                    }
                    self.handle_decision(decision).await;
                },
                timeout_count = self.timeout_tracker.rx_first_timeout
                        .recv_many(&mut first_timeouts, TIMEOUT_BUFFER_SIZE) => {
                    if timeout_count == 0 {
                        continue;
                    }
                    self.forward_timed_out_requests(&first_timeouts).await;
                    first_timeouts.clear();
                },
                timeout_count = self.timeout_tracker.rx_second_timeout
                        .recv_many(&mut second_timeouts, TIMEOUT_BUFFER_SIZE) => {
                    if timeout_count == 0 {
                        continue;
                    }
                    self.start_regency_change(&second_timeouts);
                    second_timeouts.clear();
                },
            }
        }
    }

    async fn handle_request(&mut self, request: &Request, client_id: ClientId) {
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
        self.last_sequence.insert(client_id, expected_sequence);
        self.to_order.insert(request.id, (request.clone(), client_id));
        if !self.stopped {
            self.timeout_tracker.start_first(request.id, REQUEST_TIMEOUT).await;
        }
        log::info!("Pending request from {client_id}");

        self.try_propose();
    }

    fn try_propose(&mut self) {
        if self.to_order.is_empty() || self.current_instance.is_some() || self.stopped {
            return;
        }
        let batch = (self.fairness_predicate)(&self.to_order.values().collect());
        if batch.is_empty() {
            log::error!("Selected an empty batch while there are still pending requests");
            return;
        }
        let highest_instance = self.decision_log.last_key_value().map_or(0, |it| *it.0);
        self.current_instance = Some(highest_instance + 1);
        self.consensus.0.propose(self.current_instance.unwrap(), self.get_leader(), &batch);
    }

    async fn forward_timed_out_requests(&mut self, timeouts: &Vec<RequestId>) {
        let to_forward: Vec<(Request, ClientId)> = timeouts
            .iter()
            .filter(|id| self.to_order.contains_key(id))
            .map(|id| self.to_order[id].clone())
            .collect();
        let Ok(msg) = serde_bare::to_vec(&ReplicaMessage::Forwarded(to_forward)) else {
            log::error!("Failed to serialize ReplicaMessage::Forwarded");
            return;
        };
        let _ = self.replica_front.0.broadcast(msg).await;
        for id in timeouts {
            self.timeout_tracker.start_second(*id, REQUEST_TIMEOUT).await;
        }
    }

    fn start_regency_change(&mut self, timeouts: &Vec<RequestId>) {
        // TODO
    }

    async fn handle_replica_message(&mut self, msg: &ReplicaMessage, replica: ReplicaId) {
        match msg {
            ReplicaMessage::Forwarded(requests) => {
                log::info!("{} forwarded request(s) from {}", requests.len(), replica);
                for request in requests {
                    self.handle_request(&request.0, request.1).await;
                }
            }
            ReplicaMessage::Stop => todo!(),
            ReplicaMessage::StopData => todo!(),
            ReplicaMessage::Sync => todo!(),
        }
    }

    async fn handle_decision(&mut self, decision: Decision) {
        if let Some(i) = self.current_instance
            && i == decision.instance
        {
            self.current_instance = None;
        }
        self.timeout_tracker.cancel_all(decision.value.iter().map(|r| &r.0.id).collect()).await;
        for (request, client_id) in &decision.value {
            let Some(_) = self.to_order.remove(&request.id) else {
                log::error!("Decided request missing from ToOrder (sequence {})", request.sequence);
                // Panic? This should never happen
                continue;
            };
            let result = self.state.execute(&request.command);
            let reply = serde_bare::to_vec(&Reply { sequence: request.sequence, result }).unwrap();
            let _ = self.client_front.0.send(*client_id, reply).await;
        }
        self.decision_log.insert(decision.instance, decision);
    }

    fn get_leader(&self) -> &ReplicaId {
        &self.replicas[self.regency]
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use tokio::{
        sync::{mpsc, oneshot},
        time::timeout,
    };

    use crate::{
        p2p::peer::{MessageWithSource, MockPeer},
        replica::{REQUEST_TIMEOUT, Replica, ReplicaMessage},
        state::MockState,
        types::{ClientId, FairnessPredicate, ReplicaId, Reply, Request},
        vpconsensus::{Decision, MockVPConsensus},
    };

    const REPLICA_ID_COUNT: usize = 4;
    const CLIENT_ID: SocketAddr = ClientId::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6000);

    #[tokio::test]
    async fn receive_forwarded_request() {
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(100));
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
        let source = fixture.replica_ids[1];
        fixture.repl_to_repl.send(MessageWithSource { data, source }).await.unwrap();

        assert_task_does_not_panic(task).await;
    }

    #[tokio::test]
    async fn forward_on_first_timeout() {
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(100));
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
        tokio::time::sleep(REQUEST_TIMEOUT).await;

        assert_task_does_not_panic(task).await;
    }

    #[tokio::test]
    async fn full_normal_phase() {
        const START_VALUE: u32 = 0;
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(100));
        let mut mock_sequence = mockall::Sequence::new();

        let cons_to_repl = fixture.cons_to_repl.clone();
        fixture.replica.consensus.0.expect_propose().in_sequence(&mut mock_sequence).return_once(
            move |_, _, batch| {
                log::info!("VP-Consensus sends its decision to the replica");
                let request = batch[0].clone();
                tokio::spawn(async move {
                    let _ = cons_to_repl
                        .send(Decision { instance: 1, value: vec![request], proof: vec![] })
                        .await;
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

        let answer = timeout(Duration::from_millis(500), rx.recv()).await.unwrap().unwrap();
        assert_eq!(answer, START_VALUE + 1);
        assert_task_does_not_panic(task).await;
    }

    #[tokio::test]
    async fn discard_empty_batch() {
        // max_batch = 0
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(0));
        fixture.replica.consensus.0.expect_propose().never();
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let command = Vec::new();
        let data = serde_bare::to_vec(&Request::new(1, command)).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();

        assert_task_does_not_panic(task).await;
    }

    #[tokio::test]
    async fn propose_correctly_selected_batch() {
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(100));
        fixture.replica.consensus.0.expect_propose().return_once(|seq, _, batch| {
            assert!(!batch.is_empty());
            assert_eq!(batch[0].1, CLIENT_ID);
            assert_eq!(seq, 1);
        });
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let command = Vec::new();
        let data = serde_bare::to_vec(&Request::new(1, command)).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();

        assert_task_does_not_panic(task).await;
    }

    #[tokio::test]
    async fn ignore_request_with_unexpected_seq_number() {
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(100));
        fixture.replica.consensus.0.expect_propose().never();
        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let wrong_seq = 10;
        let command = Vec::new();
        let data = serde_bare::to_vec(&Request::new(wrong_seq, command)).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();

        assert_task_does_not_panic(task).await;
    }

    #[tokio::test]
    async fn ignore_client_message_if_it_is_not_a_request() {
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(100));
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

        assert_task_does_not_panic(task).await;
    }

    struct Fixture {
        replica: Replica<MockState, MockPeer, MockVPConsensus>,
        replica_ids: Vec<ReplicaId>,
        client_to_repl: mpsc::Sender<MessageWithSource>,
        repl_to_repl: mpsc::Sender<MessageWithSource>,
        cons_to_repl: mpsc::Sender<Decision>,
    }

    impl Fixture {
        fn new(replica_count: usize, fairness_predicate: Box<FairnessPredicate>) -> Self {
            const CHANNEL_SIZE: usize = 32;
            let _ = env_logger::builder()
                .filter_level(log::LevelFilter::Trace)
                .is_test(true)
                .try_init();

            let replica_ids: Vec<ReplicaId> = (0..replica_count)
                .map(|i| ReplicaId::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000 + i as u16))
                .collect();
            let (client_to_repl, client_from_repl) = mpsc::channel(CHANNEL_SIZE);
            let (repl_to_repl, repl_from_repl) = mpsc::channel(CHANNEL_SIZE);
            let (cons_to_repl, cons_from_repl) = mpsc::channel(CHANNEL_SIZE);
            Fixture {
                replica: Replica::new(
                    replica_ids.clone(),
                    MockState::new(),
                    (MockPeer::new(), client_from_repl),
                    (MockPeer::new(), repl_from_repl),
                    (MockVPConsensus::new(), cons_from_repl),
                    fairness_predicate,
                ),
                replica_ids,
                client_to_repl,
                repl_to_repl,
                cons_to_repl,
            }
        }
    }

    fn mock_fair(max_batch: usize) -> Box<FairnessPredicate> {
        Box::new(move |to_order| to_order.iter().take(max_batch).copied().collect())
    }

    async fn assert_task_does_not_panic(handle: tokio::task::JoinHandle<()>) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        handle.abort();
        if let Err(e) = handle.await
            && e.is_panic()
        {
            std::panic::resume_unwind(e.into_panic())
        }
    }
}
