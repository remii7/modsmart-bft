use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    time::Duration,
};

use tokio::sync::mpsc;

use crate::{
    p2p::peer::{ForwardedMessage, Peer},
    timer::Timer,
    types::{ClientId, ConsensusInstance, FairnessPredicate, ReplicaId, Request, Sequence},
    vpconsensus::{Decision, VPConsensus},
};

// TODO Make this configurable
const REQUEST_TIMEOUT: Duration = Duration::from_secs(1);

type Regency = usize;

pub struct Replica<TPeer: Peer, TCons: VPConsensus> {
    replicas: Vec<ReplicaId>,
    client_front: (TPeer, mpsc::Receiver<ForwardedMessage>),
    repl_front: (TPeer, mpsc::Receiver<ForwardedMessage>),
    consensus: (TCons, mpsc::Receiver<Decision>),
    fairness_predicate: Box<FairnessPredicate>,
    regency: Regency,
    last_sequence_num: HashMap<ClientId, Sequence>,
    to_order: Vec<(Request, ClientId)>,
    timers: HashMap<Request, Timer>,
    pending_decisions: Vec<Decision>,
    decision_log: BTreeMap<ConsensusInstance, Decision>,
    current_instance: Option<ConsensusInstance>,
    stopped: bool,
}

impl<TPeer: Peer, TCons: VPConsensus> Replica<TPeer, TCons> {
    pub fn new(
        replicas: Vec<ReplicaId>, client_front: (TPeer, mpsc::Receiver<ForwardedMessage>),
        repl_front: (TPeer, mpsc::Receiver<ForwardedMessage>),
        consensus: (TCons, mpsc::Receiver<Decision>), fairness_predicate: Box<FairnessPredicate>,
    ) -> Self {
        Self {
            replicas,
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

    pub async fn run(&mut self) {
        loop {
            tokio::select! {
                Some(msg) = self.client_front.1.recv() => {
                    let Ok(request) = serde_bare::from_slice::<Request>(&msg.data) else {
                        log::warn!("Failed to deserialize request from {}", msg.source);
                        continue;
                    };
                    self.request_received(&request, msg.source);
                },
                Some(msg) = self.repl_front.1.recv() => todo!(),
                Some(decision) = self.consensus.1.recv() => {
                    if self.stopped {
                        self.pending_decisions.push(decision);
                        continue;
                    }
                    if let Some(i) = self.current_instance && i == decision.instance {
                        self.current_instance = None;
                    }
                    for request in &decision.value {
                        if let Some(t) = self.timers.get_mut(request) { t.cancel(); }
                        todo!();
                    }
                    self.decision_log.insert(decision.instance, decision);
                },
            }
        }
    }

    fn request_received(&mut self, request: &Request, client_id: ClientId) {
        if let Entry::Vacant(e) = self.last_sequence_num.entry(client_id) {
            e.insert(0);
        }
        let expected_seq = self.last_sequence_num[&client_id] + 1;
        if expected_seq != request.next_sequence {
            log::warn!(
                "Received request from {} with seq {}, expected {}",
                client_id,
                request.next_sequence,
                expected_seq
            );
            return;
        }
        self.to_order.push((request.clone(), client_id));
        self.last_sequence_num.insert(client_id, request.next_sequence);
        if !self.stopped {
            let timer = Timer::start(REQUEST_TIMEOUT, || {
                // Sync phase?
                todo!();
            });
            self.timers.insert(request.clone(), timer);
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
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr}, time::Duration,
    };

    use tokio::sync::{mpsc, oneshot};

    use crate::{
        p2p::peer::{ForwardedMessage, MockPeer},
        replica::Replica,
        types::{ClientId, FairnessPredicate, ReplicaId, Request},
        vpconsensus::{Decision, MockVPConsensus},
    };

    const REPLICA_ID_COUNT: usize = 4;
    const CLIENT_ID: SocketAddr = ClientId::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6000);

    #[tokio::test]
    async fn discard_empty_batch() {
        // max_batch = 0
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(0));
        fixture.replica.consensus.0.expect_propose().never();
        let task = tokio::spawn(async move { fixture.replica.run().await; });

        let command = Vec::new();
        let data = serde_bare::to_vec(&Request { next_sequence: 1, command }).unwrap();
        fixture
            .tx_client
            .send(ForwardedMessage { data, source: CLIENT_ID })
            .await
            .unwrap();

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
        let task = tokio::spawn(async move { fixture.replica.run().await; });

        let command = Vec::new();
        let data = serde_bare::to_vec(&Request { next_sequence: 1, command }).unwrap();
        fixture
            .tx_client
            .send(ForwardedMessage { data, source: CLIENT_ID })
            .await
            .unwrap();

        assert_task_does_not_panic(task).await;
    }

    #[tokio::test]
    async fn ignore_request_with_unexpected_seq_number() {
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(100));
        fixture.replica.consensus.0.expect_propose().never();
        let task = tokio::spawn(async move { fixture.replica.run().await; });

        let wrong_seq = 10;
        let command = Vec::new();
        let data = serde_bare::to_vec(&Request { next_sequence: wrong_seq, command }).unwrap();
        fixture
            .tx_client
            .send(ForwardedMessage { data, source: CLIENT_ID })
            .await
            .unwrap();

        assert_task_does_not_panic(task).await;
    }

    #[tokio::test]
    async fn ignore_client_message_if_it_is_not_a_request() {
        let mut fixture = Fixture::new(REPLICA_ID_COUNT, mock_fair(100));
        fixture.replica.consensus.0.expect_propose().never();
        let task = tokio::spawn(async move { fixture.replica.run().await; });

        let wrong_req_format = Vec::new();
        fixture
            .tx_client
            .send(ForwardedMessage { data: wrong_req_format, source: CLIENT_ID })
            .await
            .unwrap();

        assert_task_does_not_panic(task).await;
    }

    struct Fixture {
        replica: Replica<MockPeer, MockVPConsensus>,
        replica_ids: Vec<ReplicaId>,
        tx_client: mpsc::Sender<ForwardedMessage>,
        tx_replica: mpsc::Sender<ForwardedMessage>,
        tx_cons: mpsc::Sender<Decision>,
    }

    impl Fixture {
        fn new(
            replica_count: usize,
            fairness_predicate: Box<FairnessPredicate>,
        ) -> Self {
            let _ =
                env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

            let replica_ids: Vec<ReplicaId> = (0..replica_count)
                .map(|i| ReplicaId::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000 + i as u16))
                .collect();
            let (tx_client, rx_client) = mpsc::channel(32);
            let (tx_replica, rx_replica) = mpsc::channel(32);
            let (tx_cons, rx_cons) = mpsc::channel(32);
            Fixture {
                replica: Replica::new(
                    replica_ids.clone(),
                    (mock_client_front(), rx_client),
                    (mock_replica_front(), rx_replica),
                    (mock_vp(), rx_cons),
                    fairness_predicate,
                ),
                replica_ids,
                tx_client,
                tx_replica,
                tx_cons,
            }
        }
    }

    fn mock_vp() -> MockVPConsensus {
        MockVPConsensus::new()
    }

    fn mock_client_front() -> MockPeer {
        let mut peer = MockPeer::new();
        peer.expect_send().returning(|_, _| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        peer.expect_broadcast().returning(|_| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        peer
    }

    fn mock_replica_front() -> MockPeer {
        let mut peer = MockPeer::new();
        peer.expect_send().returning(|_, _| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        peer.expect_broadcast().returning(|_| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        peer
    }
    
    fn mock_fair(max_batch: usize) -> Box<FairnessPredicate> {
        Box::new(move |to_order| {
            to_order.iter().take(max_batch).cloned().collect()
        })
    }

    async fn assert_task_does_not_panic(handle: tokio::task::JoinHandle<()>) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        handle.abort();
        if let Err(e) = handle.await && e.is_panic() {
            std::panic::resume_unwind(e.into_panic())
        }
    }
}
