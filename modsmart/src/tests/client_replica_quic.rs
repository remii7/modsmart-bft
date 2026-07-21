use std::time::Duration;

use network::crypto::keygen::derive_private_public_keys;
use tokio::task::JoinSet;

use crate::{
    node::state::MockState,
    tests::{
        client_replica_quic::fixture::{
            DEFAULT_REPLICA_COUNT, Fixture, MockConsensusHandler, RoleType,
        },
        common::assert_tasks_do_not_panic,
    },
};

const DEFAULT_ASSERT_WAIT: Duration = Duration::from_millis(750);

#[tokio::test]
async fn receive_expected_reply_using_only_correct_replicas() {
    let (mut fixture, tasks) = setup_correct_replicas_for_echo(DEFAULT_REPLICA_COUNT).await;
    let echo_string = b"hi";
    let reply = fixture.client.invoke(echo_string.to_vec()).await.expect("Failed to receive reply");
    assert_eq!(&reply.result, echo_string, "Wrong result");
    assert_tasks_do_not_panic(tasks, DEFAULT_ASSERT_WAIT).await;
}

#[tokio::test]
async fn cannot_reach_reply_quorum_with_1_correct_replica_and_3_unresponsive() {
    let (mut fixture, tasks) = setup_correct_replicas_for_echo(1).await;
    // Pretending the other 3 are dead
    let echo_string = b"hi";
    let res = fixture.client.invoke(echo_string.to_vec()).await.inspect_err(|e| log::info!("{e}"));
    assert!(res.is_err());
    assert_tasks_do_not_panic(tasks, DEFAULT_ASSERT_WAIT).await;
}

#[tokio::test]
async fn faulty_leader_triggers_a_regency_change_with_3_correct_replicas() {
    let mut fixture = Fixture::new(DEFAULT_REPLICA_COUNT);
    let mut set = JoinSet::new();

    // Spawning a faulty leader that prevents all replicas from reaching a consensus
    let key = derive_private_public_keys(&fixture.replica_pairs[0]).0;

    let mut state = MockState::new();
    state.expect_execute().return_once(<[u8]>::to_vec);
    let consensus = MockConsensusHandler::new(0, key.clone(), RoleType::RegencyChangeFaultyLeader);
    let mut replica = fixture.create_replica(state, consensus);
    set.spawn(async move {
        replica.0.listen().await;
    });

    // To simulate a consensus not being reached right away, replicas will save the batch for when
    // the sync phase ends, at which point a Decision will be created with the new leader on
    // VP-Timeout (or at least this is what I expect will happen using a proper consensus protocol).
    for id in 1..DEFAULT_REPLICA_COUNT {
        let key = derive_private_public_keys(&fixture.replica_pairs[id]).0;

        let mut state = MockState::new();
        state.expect_execute().return_once(<[u8]>::to_vec);
        let consensus =
            MockConsensusHandler::new(id, key.clone(), RoleType::RegencyChangeCorrectReplica);
        let mut replica = fixture.create_replica(state, consensus);
        set.spawn(async move {
            replica.0.listen().await;
        });
    }

    let echo_string = b"hi";
    let reply = fixture.client.invoke(echo_string.to_vec()).await.expect("Failed to receive reply");
    assert_eq!(&reply.result, echo_string, "Wrong result");
    assert_tasks_do_not_panic(set, DEFAULT_ASSERT_WAIT).await;
}

async fn setup_correct_replicas_for_echo(correct: usize) -> (Fixture, JoinSet<()>) {
    let mut fixture = Fixture::new(DEFAULT_REPLICA_COUNT);
    let mut set = JoinSet::new();

    for id in 0..correct {
        let key = derive_private_public_keys(&fixture.replica_pairs[id]).0;

        let mut state = MockState::new();
        state.expect_execute().return_once(<[u8]>::to_vec);
        let consensus = MockConsensusHandler::new(id, key.clone(), RoleType::Echo);
        let mut replica = fixture.create_replica(state, consensus);
        set.spawn(async move {
            replica.0.listen().await;
        });
    }
    (fixture, set)
}

mod fixture {
    use std::{
        error::Error,
        mem,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use network::{
        crypto::{
            keygen::{derive_private_public_keys, generate_key_pair, self_signed_cert},
            pk::{CertificateDer, PrivateKey, PublicKey, Signed},
        },
        p2p::{
            peer::{Contact, Peer},
            quic::QuicPeer,
        },
        trust::Trusted,
    };
    use rcgen::KeyPair;
    use serde::{Deserialize, Serialize};
    use tokio::sync::mpsc;

    use crate::{
        client::{Client, ClientConfigBuilder},
        node::{
            config::{ReplicaConfig, ReplicaConfigBuilder},
            replica::Replica,
            state::MockState,
        },
        request::Request,
        tests::common::{MockDecisionVerifier, mock_fair, signed_decision},
        types::{ConsensusInstance, RegencyNumber, ReplicaId},
        vpconsensus::{Decision, VPConsensus},
    };

    pub(crate) const DEFAULT_REPLICA_COUNT: usize = 4;
    const REPLICA_BASE_PORT: usize = 5000;

    const CLIENT_PORT: u16 = 6000;
    const CLIENT_RECV_TIMEOUT: Duration = Duration::from_secs(2);

    const HOSTNAME: &str = "localhost";
    const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

    const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
    const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
    const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;

    struct MockConsensus {
        id: usize,
        key: PrivateKey,
        rx_command: mpsc::Receiver<ConsensusMessage>,
        tx_decision: mpsc::Sender<Signed<Decision>>,
        // Used in the regency change test by RegencyChangeCorrectReplica
        pending: Vec<Signed<Request>>,
    }

    pub(crate) enum RoleType {
        // Used in the echo tests
        Echo,
        // Both used in the regency change test
        RegencyChangeFaultyLeader,
        RegencyChangeCorrectReplica,
    }

    impl MockConsensus {
        fn new(
            id: usize, key: PrivateKey, rx_command: mpsc::Receiver<ConsensusMessage>,
            tx_decision: mpsc::Sender<Signed<Decision>>,
        ) -> Self {
            Self { id, key, rx_command, tx_decision, pending: Vec::default() }
        }

        async fn listen(mut self, role: RoleType) {
            while let Some(msg) = self.rx_command.recv().await {
                match role {
                    RoleType::Echo => self.handle_echo(msg).await,
                    RoleType::RegencyChangeFaultyLeader => {
                        self.handle_reg_change_faulty_leader(msg).await
                    }
                    RoleType::RegencyChangeCorrectReplica => {
                        self.handle_reg_change_correct_replica(msg).await
                    }
                }
            }
        }

        async fn handle_echo(&mut self, msg: ConsensusMessage) {
            match msg {
                ConsensusMessage::Propose { instance, batch, .. } => {
                    let decision = Decision::new(self.id, batch, instance);
                    let _ =
                        self.tx_decision.send(signed_decision(decision, &self.key).unwrap()).await;
                }
                ConsensusMessage::Timeout { .. } => (),
            }
        }

        async fn handle_reg_change_faulty_leader(&mut self, msg: ConsensusMessage) {
            match msg {
                ConsensusMessage::Propose { .. } => log::error!("Faulty leader: ignoring propose"),
                ConsensusMessage::Timeout { .. } => log::error!("Faulty leader: ignoring timeout"),
            }
        }

        async fn handle_reg_change_correct_replica(&mut self, msg: ConsensusMessage) {
            match msg {
                ConsensusMessage::Propose { mut batch, .. } => {
                    mem::swap(&mut self.pending, &mut batch);
                }
                ConsensusMessage::Timeout { instance, .. } => {
                    let values = mem::take(&mut self.pending);
                    let decision = Decision::new(self.id, values, instance);
                    let _ =
                        self.tx_decision.send(signed_decision(decision, &self.key).unwrap()).await;
                }
            }
        }
    }

    pub(crate) struct MockConsensusHandler {
        tx_command: mpsc::Sender<ConsensusMessage>,
        rx_decision: mpsc::Receiver<Signed<Decision>>,
    }

    #[derive(Serialize, Deserialize)]
    pub(crate) enum ConsensusMessage {
        Propose { instance: ConsensusInstance, leader: ReplicaId, batch: Vec<Signed<Request>> },
        Timeout { instance: ConsensusInstance, leader: ReplicaId, regency: RegencyNumber },
    }

    impl MockConsensusHandler {
        pub(crate) fn new(id: usize, key: PrivateKey, role: RoleType) -> Self {
            const CH_SIZE: usize = 32;
            let (tx_decision, rx_decision) = mpsc::channel(CH_SIZE);
            let (tx_command, rx_command) = mpsc::channel(CH_SIZE);

            let actor = MockConsensus::new(id, key, rx_command, tx_decision);
            tokio::spawn(async move {
                actor.listen(role).await;
            });

            Self { tx_command, rx_decision }
        }
    }

    impl VPConsensus for MockConsensusHandler {
        fn propose(
            &mut self, instance: ConsensusInstance, leader: ReplicaId, batch: Vec<&Signed<Request>>,
        ) {
            let batch = batch.into_iter().cloned().collect();
            let cmd = ConsensusMessage::Propose { instance, leader, batch };
            let tx = self.tx_command.clone();
            tokio::spawn(async move {
                let _ = tx.send(cmd).await;
            });
        }

        fn timeout(
            &mut self, instance: ConsensusInstance, leader: ReplicaId, regency: RegencyNumber,
        ) {
            let cmd = ConsensusMessage::Timeout { instance, leader, regency };
            let tx = self.tx_command.clone();
            tokio::spawn(async move {
                let _ = tx.send(cmd).await;
            });
        }

        fn on_decision(&mut self) -> &mut mpsc::Receiver<Signed<Decision>> {
            &mut self.rx_decision
        }
    }

    pub(crate) struct Fixture {
        pub client: Client<QuicPeer>,
        pub replica_pairs: Vec<KeyPair>,
        replica_keys: Vec<(PrivateKey, PublicKey)>,
        client_pair: KeyPair,
        client_keys: (PrivateKey, PublicKey),
        replica_contacts: Vec<Contact>,
        client_contact: Contact,
        last_replica_id: usize,
    }

    impl Fixture {
        pub fn new(replica_count: usize) -> Self {
            let _ = env_logger::builder()
                .filter_level(log::LevelFilter::Trace)
                .is_test(true)
                .try_init();

            let replica_addresses: Vec<_> = (0..replica_count)
                .map(|i| format!("127.0.0.1:{}", REPLICA_BASE_PORT + i).parse().unwrap())
                .collect();

            let replica_pairs: Vec<_> = (0..replica_count).map(|_| generate_key_pair()).collect();
            let replica_keys: Vec<_> =
                replica_pairs.iter().map(&derive_private_public_keys).collect();
            let client_pair = generate_key_pair();
            let client_keys = derive_private_public_keys(&client_pair);

            let replica_contacts: Vec<_> =
                replica_addresses.iter().map(|a| Contact::new(*a, HOSTNAME.to_string())).collect();

            let client_plus_replica_certs: Vec<_> =
                std::iter::once(self_signed_cert(&client_pair, HOSTNAME))
                    .chain(replica_pairs.iter().map(|p| self_signed_cert(p, HOSTNAME)))
                    .collect();
            let peer =
                local_peer(CLIENT_PORT, &client_plus_replica_certs, &vec![client_keys.clone()], 0)
                    .unwrap();
            let client_config = ClientConfigBuilder::new()
                .private_key(client_keys.0.clone())
                .recv_timeout(CLIENT_RECV_TIMEOUT)
                .build()
                .unwrap();
            let client_contact = Contact::new(peer.address(), HOSTNAME.to_string());
            let replica_contacts_with_keys: Vec<_> = replica_contacts
                .iter()
                .cloned()
                .zip(replica_keys.iter().map(|k| k.1.clone()))
                .collect();

            let client = Client::new(Trusted::new(replica_contacts_with_keys), peer, client_config);

            Fixture {
                client,
                replica_pairs,
                replica_keys,
                client_pair,
                client_keys,
                replica_contacts,
                client_contact,
                last_replica_id: 0,
            }
        }

        pub fn create_replica(
            &mut self, state: MockState, consensus: MockConsensusHandler,
        ) -> FixtureReplica {
            let id = self.last_replica_id;
            assert!(
                id < self.replica_pairs.len(),
                "Exceeded replica count ({DEFAULT_REPLICA_COUNT})"
            );
            self.last_replica_id = id + 1;
            FixtureReplica::new(
                id,
                state,
                consensus,
                &self.replica_contacts,
                &self.client_contact,
                &self.replica_pairs,
                &self.replica_keys,
                &self.client_pair,
                &self.client_keys,
            )
        }
    }

    pub(crate) struct FixtureReplica(
        pub Replica<MockState, QuicPeer, MockConsensusHandler, MockDecisionVerifier>,
    );

    impl FixtureReplica {
        fn new(
            id: usize, state: MockState, consensus: MockConsensusHandler,
            replica_contacts: &[Contact], client_contact: &Contact, replica_pairs: &[KeyPair],
            replica_keys: &[(PrivateKey, PublicKey)], client_pair: &KeyPair,
            client_keys: &(PrivateKey, PublicKey),
        ) -> Self {
            let replica_certs: Vec<_> =
                replica_pairs.iter().map(|p| self_signed_cert(p, HOSTNAME)).collect();
            // Replica certs + client cert for QuicPeer
            let replica_certs_plus_client: Vec<_> = replica_certs
                .iter()
                .cloned()
                .chain(std::iter::once(self_signed_cert(client_pair, HOSTNAME)))
                .collect();
            let replica_keys_plus_client: Vec<_> =
                replica_keys.iter().cloned().chain(std::iter::once(client_keys.clone())).collect();

            let peer = local_peer(
                replica_contacts[id].address.port(),
                &replica_certs_plus_client,
                &replica_keys_plus_client,
                id,
            )
            .unwrap();
            let replica_contacts_with_keys: Vec<_> = replica_contacts
                .iter()
                .cloned()
                .zip(replica_keys.iter().map(|p| p.1.clone()))
                .collect();

            let trusted_replicas = Trusted::new(replica_contacts_with_keys);
            let decision_verifier = MockDecisionVerifier { replicas: trusted_replicas.clone() };

            FixtureReplica(Replica::new(
                trusted_replicas,
                Trusted::new(vec![(client_contact.clone(), client_keys.1.clone())]),
                consensus,
                default_replica_config(id),
                state,
                peer,
                decision_verifier,
            ))
        }
    }

    fn default_replica_config(id: ReplicaId) -> ReplicaConfig {
        ReplicaConfigBuilder::new()
            .id(id)
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap()
    }

    fn local_peer(
        port: u16, certs: &[CertificateDer<'static>], keys: &[(PrivateKey, PublicKey)], idx: usize,
    ) -> Result<QuicPeer, Box<dyn Error>> {
        let addr = SocketAddr::new(IpAddr::V4(HOST), port);
        let (my_cert, my_key) = (&certs[idx], &keys[idx].0);
        QuicPeer::with_single_cert_configs(addr, certs, my_key, my_cert)
    }
}
