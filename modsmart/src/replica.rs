use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{
    p2p::peer::{MessageWithSource, Peer},
    state::State,
    timer::Timer,
    types::{ClientId, ConsensusInstance, FairnessPredicate, ReplicaId, Reply, Request, Sequence},
    vpconsensus::{Decision, VPConsensus},
};

// TODO Make this configurable
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);

type Regency = usize;

pub struct Replica<TState: State, TPeer: Peer, TCons: VPConsensus> {
    replicas: Vec<ReplicaId>,
    state: TState,
    client_front: (TPeer, mpsc::Receiver<MessageWithSource>),
    repl_front: (TPeer, mpsc::Receiver<MessageWithSource>),
    consensus: (TCons, mpsc::Receiver<Decision>),
    fairness_predicate: Box<FairnessPredicate>,
    regency: Regency,
    last_sequence_num: HashMap<ClientId, Sequence>,
    to_order: Vec<(Request, ClientId)>,
    timers: HashMap<(Request, ClientId), Timer>,
    pending_decisions: Vec<Decision>,
    decision_log: BTreeMap<ConsensusInstance, Decision>,
    current_instance: Option<ConsensusInstance>,
    stopped: bool,
}

impl<TState: State, TPeer: Peer, TCons: VPConsensus> Replica<TState, TPeer, TCons> {
    pub fn new(
        replicas: Vec<ReplicaId>, state: TState,
        client_front: (TPeer, mpsc::Receiver<MessageWithSource>),
        repl_front: (TPeer, mpsc::Receiver<MessageWithSource>),
        consensus: (TCons, mpsc::Receiver<Decision>), fairness_predicate: Box<FairnessPredicate>,
    ) -> Self {
        Self {
            replicas,
            state,
            client_front,
            repl_front,
            consensus,
            fairness_predicate,
            regency: Regency::default(),
            last_sequence_num: HashMap::default(),
            to_order: Vec::default(),
            timers: HashMap::default(),
            pending_decisions: Vec::default(),
            decision_log: BTreeMap::default(),
            current_instance: None,
            stopped: false,
        }
    }

    /// Listens to incoming messages from clients and other replicas.
    /// It is meant to be executed as an async task via [`tokio::spawn`].
    pub async fn listen(&mut self) {
        loop {
            tokio::select! {
                Some(msg) = self.client_front.1.recv() => {
                    let Ok(request) = serde_bare::from_slice::<Request>(&msg.data) else {
                        log::error!("Failed to deserialize request from client {}", msg.source);
                        continue;
                    };
                    self.handle_request(&request, msg.source);
                },
                Some(msg) = self.repl_front.1.recv() => {
                    let Ok(replica_msg) = serde_bare::from_slice::<ReplicaMessage>(&msg.data) else {
                        log::error!("Failed to deserialize message from replica {}", msg.source);
                        continue;
                    };
                    self.handle_replica_message(&replica_msg);
                },
                Some(decision) = self.consensus.1.recv() => {
                    if self.stopped {
                        self.pending_decisions.push(decision);
                        continue;
                    }
                    self.handle_decision(decision).await;
                }
            }
        }
    }

    fn handle_request(&mut self, request: &Request, client_id: ClientId) {
        let expected_seq = self.last_sequence_num.get(&client_id).unwrap_or(&0) + 1;
        if expected_seq != request.next_sequence {
            log::warn!(
                "Request from {} with seq {}, expected seq {}",
                client_id,
                request.next_sequence,
                expected_seq,
            );
            return;
        }
        self.last_sequence_num.insert(client_id, request.next_sequence);
        self.to_order.push((request.clone(), client_id));
        if !self.stopped {
            let timer = Timer::start(REQUEST_TIMEOUT, || {
                // TODO
            });
            self.timers.insert((request.clone(), client_id), timer);
        }
        log::info!("Pending request from {client_id}");

        self.try_propose();
    }

    fn try_propose(&mut self) {
        if self.to_order.is_empty() || self.current_instance.is_some() || self.stopped {
            return;
        }
        let batch = (self.fairness_predicate)(&self.to_order);
        if batch.is_empty() {
            log::error!("Selected an empty batch while there are still pending requests");
            return;
        }
        let highest_instance = self.decision_log.last_key_value().map_or(0, |it| *it.0);
        self.current_instance = Some(highest_instance + 1);
        self.consensus.0.propose(
            self.current_instance.unwrap(),
            self.replicas[self.regency],
            &batch,
        );
    }

    fn handle_replica_message(&mut self, msg: &ReplicaMessage) {
        match msg {
            ReplicaMessage::Forwarded(requests) => {
                for request in requests {
                    self.handle_request(&request.0, request.1);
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
        for tuple in &decision.value {
            if let Some(timer) = self.timers.get_mut(tuple) {
                timer.cancel();
            }
            let request = &tuple.0;
            let sequence = request.next_sequence;
            let Some(idx) = self.to_order.iter().position(|it| it == tuple) else {
                log::error!("Failed to find decided value in ToOrder (seq {sequence})");
                // Panic? This should never happen
                continue;
            };
            let (_, client_id) = self.to_order.swap_remove(idx);
            let result = self.state.execute(&request.command);
            let reply = serde_bare::to_vec(&Reply { sequence, result }).unwrap();
            let _ = self.client_front.0.send(client_id, reply).await;
        }
        self.decision_log.insert(decision.instance, decision);
    }
}

#[derive(Serialize, Deserialize)]
enum ReplicaMessage {
    Forwarded(Vec<(Request, ClientId)>),
    Stop,
    StopData,
    Sync,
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
        replica::Replica,
        state::MockState,
        types::{ClientId, FairnessPredicate, ReplicaId, Reply, Request},
        vpconsensus::{Decision, MockVPConsensus},
    };

    const REPLICA_ID_COUNT: usize = 4;
    const CLIENT_ID: SocketAddr = ClientId::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6000);

    #[tokio::test]
    async fn full_normal_phase() {
        const START_VALUE: u32 = 0;
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(100));

        let cons_to_repl = fixture.cons_to_repl.clone();
        fixture.replica.consensus.0.expect_propose().return_once(move |_, _, batch| {
            // VP-Consensus module sends its decision to the replica
            let request = batch[0].clone();
            tokio::spawn(async move {
                let _ = cons_to_repl
                    .send(Decision { instance: 1, value: vec![request], proof: vec![] })
                    .await;
            });
        });

        fixture.replica.state.expect_execute().return_once(|cmd| {
            // Replica executes the command
            let number = serde_bare::from_slice::<u32>(cmd).unwrap();
            serde_bare::to_vec(&(number + 1)).unwrap()
        });

        let (tx, mut rx) = mpsc::channel(1);
        fixture.replica.client_front.0.expect_send().return_once(move |_, msg| {
            // Client receives a reply from the replica
            let reply = serde_bare::from_slice::<Reply>(&msg).unwrap();
            let res = serde_bare::from_slice::<u32>(&reply.result).unwrap();
            tokio::spawn(async move {
                let _ = tx.send(res).await;
            });

            let (_, rx) = oneshot::channel();
            Ok(rx)
        });

        let task = tokio::spawn(async move {
            fixture.replica.listen().await;
        });

        let n = serde_bare::to_vec(&START_VALUE).unwrap();
        let data = serde_bare::to_vec(&Request { next_sequence: 1, command: n }).unwrap();
        fixture.client_to_repl.send(MessageWithSource { data, source: CLIENT_ID }).await.unwrap();
        tokio::task::yield_now().await;

        let answer = timeout(Duration::from_secs(500), rx.recv()).await.unwrap().unwrap();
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
        let data = serde_bare::to_vec(&Request { next_sequence: 1, command }).unwrap();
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
        let data = serde_bare::to_vec(&Request { next_sequence: 1, command }).unwrap();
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
        let data = serde_bare::to_vec(&Request { next_sequence: wrong_seq, command }).unwrap();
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
            let _ =
                env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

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
        Box::new(move |to_order| to_order.iter().take(max_batch).cloned().collect())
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
