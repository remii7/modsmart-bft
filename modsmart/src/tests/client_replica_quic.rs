use std::time::Duration;

use tokio::{task::JoinSet, time::timeout};

use crate::{
    state::MockState,
    tests::{
        client_replica_quic::fixture::{DEFAULT_REPLICA_COUNT, Fixture, RoleType},
        common::assert_tasks_do_not_panic,
    },
};

const DEFAULT_ASSERT_WAIT: Duration = Duration::from_millis(750);

#[tokio::test]
async fn receive_expected_reply_using_only_correct_replicas() {
    let (mut fixture, tasks) = setup_correct_replicas_for_echo(DEFAULT_REPLICA_COUNT);
    let echo_string = b"hi";
    fixture.client.invoke(echo_string.to_vec()).expect("Invoke failed");
    let (_, result) = timeout(Duration::from_secs(5), fixture.client.recv_result())
        .await
        .expect("Elapsed")
        .expect("Failed to receive reply");
    assert_eq!(&result, echo_string, "Wrong result");
    assert_tasks_do_not_panic(tasks, DEFAULT_ASSERT_WAIT).await;
}

#[tokio::test]
async fn cannot_reach_reply_quorum_with_1_correct_replica_and_3_unresponsive() {
    // Pretending the other 3 are dead
    let (mut fixture, tasks) = setup_correct_replicas_for_echo(1);
    let echo_string = b"hi";
    fixture.client.invoke(echo_string.to_vec()).expect("Invoke failed");
    let res = timeout(Duration::from_millis(500), fixture.client.recv_result()).await;
    assert!(res.is_err());
    assert_tasks_do_not_panic(tasks, DEFAULT_ASSERT_WAIT).await;
}

#[tokio::test]
async fn faulty_leader_triggers_a_regency_change_with_3_correct_replicas() {
    let mut fixture = Fixture::new(DEFAULT_REPLICA_COUNT);
    let mut set = JoinSet::new();

    // Spawning a faulty leader that prevents all replicas from reaching a consensus
    let mut state = MockState::new();
    state.expect_execute().return_once(Clone::clone);
    state.expect_is_command_valid().return_const(true);
    let mut replica = fixture.create_replica(state, RoleType::RegencyChangeFaultyLeader);
    set.spawn(async move {
        replica.0.listen().await;
    });

    // To simulate a consensus not being reached right away, replicas will save the batch for when
    // the sync phase ends, at which point a Decision will be created with the new leader on
    // VP-Timeout (or at least this is what I expect will happen using a proper consensus protocol).
    for _ in 1..DEFAULT_REPLICA_COUNT {
        let mut state = MockState::new();
        state.expect_execute().return_once(Clone::clone);
        state.expect_is_command_valid().return_const(true);
        let mut replica = fixture.create_replica(state, RoleType::RegencyChangeCorrectReplica);
        set.spawn(async move {
            replica.0.listen().await;
        });
    }

    let echo_string = b"hi";
    fixture.client.invoke(echo_string.to_vec()).expect("Invoke failed");
    let (_, result) = timeout(Duration::from_secs(5), fixture.client.recv_result())
        .await
        .expect("Elapsed")
        .expect("Failed to receive reply");
    assert_eq!(&result, echo_string, "Wrong result");
    assert_tasks_do_not_panic(set, DEFAULT_ASSERT_WAIT).await;
}

fn setup_correct_replicas_for_echo(correct: usize) -> (Fixture, JoinSet<()>) {
    let mut fixture = Fixture::new(DEFAULT_REPLICA_COUNT);
    let mut set = JoinSet::new();

    for _ in 0..correct {
        let mut state = MockState::new();
        state.expect_execute().return_once(Clone::clone);
        state.expect_is_command_valid().return_const(true);
        let mut replica = fixture.create_replica(state, RoleType::Echo);
        set.spawn(async move {
            replica.0.listen().await;
        });
    }
    (fixture, set)
}

mod fixture {
    use std::{collections::HashMap, error::Error, mem, net::SocketAddr, time::Duration};

    use bytes::Bytes;
    use network::{
        crypto::{
            keygen::{derive_private_public_keys, generate_key_pair, self_signed_cert},
            signing::{CertificateDer, PrivateKey, PublicKey, Signable},
        },
        p2p::{
            peer::PeerSender,
            quic::{QuicPeer, QuicSender, SimpleReceiver},
        },
        trust::Trusted,
    };
    use rcgen::KeyPair;
    use serde::{Deserialize, Serialize};
    use serde_wrapper::serialize;

    use crate::{
        client::{Client, config::ClientConfigBuilder},
        common::{ConsensusInstance, NodeAddr, NodeId},
        replica::{
            Replica,
            config::{ReplicaConfig, ReplicaConfigBuilder},
            context::ReplicaContext,
            vpconsensus::{
                Decision, ProtocolMessage, VPConsensus, VPConsensusFactory, test::MockProof,
            },
        },
        request::RequestId,
        state::MockState,
        tests::common::mock_fair,
    };

    pub(crate) const DEFAULT_REPLICA_COUNT: usize = 4;
    const REPLICA_BASE_PORT: usize = 5000;

    const CLIENT_PORT: u16 = 6000;

    const HOSTNAME: &str = "localhost";

    const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
    const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
    const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;

    pub(crate) enum RoleType {
        // Used in the echo tests
        Echo,
        // Both used in the regency change test
        RegencyChangeFaultyLeader,
        RegencyChangeCorrectReplica,
    }

    pub(crate) struct MockConsensus<S: PeerSender> {
        role: RoleType,
        sender: S,
        own_address: NodeAddr,
        // Used in the regency change test by RegencyChangeCorrectReplica
        pending: Vec<RequestId>,
        deciding: bool,
        instance: ConsensusInstance,
    }

    impl<S: PeerSender> MockConsensus<S> {
        pub(crate) fn new(role: RoleType, sender: S, own_address: NodeAddr) -> Self {
            Self { role, sender, own_address, pending: Vec::new(), deciding: false, instance: 1 }
        }
    }

    impl<S: PeerSender> VPConsensus for MockConsensus<S> {
        // Dirty shortcut so that decisions can be created in propose() and timeout()
        type Protocol = FakeProtocol;
        type Proof = MockProof;

        fn verify_proof(
            &self, _: &Decision, proof: &Self::Proof,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            match proof {
                MockProof::Valid => Ok(()),
                MockProof::Invalid => Err("Invalid".into()),
            }
        }

        fn handle_message(
            &mut self, _: NodeId, proto: Self::Protocol, _: ReplicaContext<'_, Self::Proof>,
        ) -> Option<(Decision, Self::Proof)> {
            self.deciding = false;
            self.instance += 1;
            Some(proto.0)
        }

        fn propose(
            &mut self, _: ConsensusInstance, mut batch: Vec<RequestId>,
            _: ReplicaContext<'_, Self::Proof>,
        ) {
            self.deciding = true;
            match self.role {
                RoleType::Echo => {
                    let decision = Decision::new(batch, self.instance);
                    let proto = FakeProtocol((decision, MockProof::Valid));
                    self.sender.send(self.own_address, Bytes::from(serialize(&proto).unwrap()));
                }
                RoleType::RegencyChangeFaultyLeader => {
                    log::error!("Faulty leader: ignoring propose");
                }
                RoleType::RegencyChangeCorrectReplica => {
                    mem::swap(&mut self.pending, &mut batch);
                }
            }
        }

        fn timeout(&mut self, instance: ConsensusInstance, _: ReplicaContext<'_, Self::Proof>) {
            match self.role {
                RoleType::Echo => {}
                RoleType::RegencyChangeFaultyLeader => {
                    log::error!("Faulty leader: ignoring timeout");
                }
                RoleType::RegencyChangeCorrectReplica => {
                    let ids = mem::take(&mut self.pending);
                    let decision = Decision::new(ids, instance);
                    let proto = FakeProtocol((decision, MockProof::Valid));
                    self.sender.send(self.own_address, Bytes::from(serialize(&proto).unwrap()));
                }
            }
        }

        fn is_deciding(&self) -> bool {
            self.deciding
        }
    }

    #[derive(Serialize, Deserialize)]
    pub(crate) struct FakeProtocol((Decision, MockProof));
    impl ProtocolMessage for FakeProtocol {}
    impl Signable for FakeProtocol {
        fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
            serialize(&self.0)
        }
    }

    pub(crate) struct Fixture {
        pub client: Client<QuicSender>,
        replica_keys: Vec<(PrivateKey, PublicKey)>,
        replica_certs: Vec<CertificateDer<'static>>,
        client_pair: KeyPair,
        client_keys: (PrivateKey, PublicKey),
        client_cert: CertificateDer<'static>,
        replica_addresses: Vec<NodeAddr>,
        client_address: NodeAddr,
        hostname_map: HashMap<NodeAddr, String>,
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
            let replica_certs: Vec<_> =
                replica_pairs.iter().map(|p| self_signed_cert(p, HOSTNAME)).collect();
            let replica_info: Vec<_> = replica_addresses
                .iter()
                .copied()
                .zip(replica_keys.iter().map(|k| k.1))
                .zip(replica_certs.iter().cloned())
                .map(|it| (it.0.0, it.0.1, it.1))
                .collect();

            let client_pair = generate_key_pair();
            let client_keys = derive_private_public_keys(&client_pair);
            let client_cert = self_signed_cert(&client_pair, HOSTNAME);

            let client_plus_replica_certs: Vec<_> =
                std::iter::once(client_cert.clone()).chain(replica_certs.clone()).collect();
            let client_address: SocketAddr = format!("127.0.0.1:{CLIENT_PORT}").parse().unwrap();
            let hostname_map: HashMap<_, _> = std::iter::once(&client_address)
                .chain(replica_addresses.iter())
                .map(|addr| (*addr, HOSTNAME.to_owned()))
                .collect();
            let peer = local_peer(
                client_address,
                &client_plus_replica_certs,
                std::slice::from_ref(&client_keys),
                0,
                hostname_map.clone(),
            )
            .unwrap();
            let client_config = ClientConfigBuilder::new()
                .id(0)
                .private_key(client_keys.0.clone())
                .trusted_replicas(Trusted::new(replica_info))
                .build()
                .unwrap();
            let client = Client::new(peer.into(), client_config);

            Fixture {
                client,
                replica_keys,
                replica_certs,
                client_pair,
                client_keys,
                client_cert,
                replica_addresses,
                client_address,
                hostname_map,
                last_replica_id: 0,
            }
        }

        pub fn create_replica(&mut self, state: MockState, role: RoleType) -> FixtureReplica {
            let id = self.last_replica_id;
            assert!(
                id < self.replica_addresses.len(),
                "Exceeded replica count ({DEFAULT_REPLICA_COUNT})"
            );
            self.last_replica_id = id + 1;
            FixtureReplica::new(id, state, role, self)
        }
    }

    pub(crate) struct FixtureReplica(
        pub Replica<MockState, QuicSender, SimpleReceiver, MockConsensus<QuicSender>>,
    );

    impl FixtureReplica {
        fn new(id: usize, state: MockState, role: RoleType, fixture: &Fixture) -> Self {
            // Replica certs + client cert for QuicPeer
            let replica_certs_plus_client: Vec<_> = fixture
                .replica_certs
                .iter()
                .cloned()
                .chain(std::iter::once(self_signed_cert(&fixture.client_pair, HOSTNAME)))
                .collect();
            let replica_keys_plus_client: Vec<_> = fixture
                .replica_keys
                .iter()
                .cloned()
                .chain(std::iter::once(fixture.client_keys.clone()))
                .collect();

            let peer = local_peer(
                fixture.replica_addresses[id],
                &replica_certs_plus_client,
                &replica_keys_plus_client,
                id,
                fixture.hostname_map.clone(),
            )
            .unwrap();
            let replicas_info: Vec<_> = fixture
                .replica_addresses
                .iter()
                .copied()
                .zip(fixture.replica_keys.iter().map(|p| p.1))
                .zip(fixture.replica_certs.iter().cloned())
                .map(|it| (it.0.0, it.0.1, it.1))
                .collect();

            let trusted_replicas = Trusted::new(replicas_info);
            let trusted_client = Trusted::new(vec![(
                fixture.client_address,
                fixture.client_keys.1,
                fixture.client_cert.clone(),
            )]);

            let (sender, receiver) = peer.into();
            let cloned = sender.clone();
            let consensus = MockConsensusFactory::new(role, cloned, fixture.replica_addresses[id]);
            let config = default_replica_config(
                id,
                fixture.replica_keys[id].0.clone(),
                trusted_replicas,
                trusted_client,
            );

            FixtureReplica(Replica::new(consensus, config, state, (sender, receiver)))
        }
    }

    struct MockConsensusFactory<S: PeerSender> {
        role: RoleType,
        sender: S,
        own_address: NodeAddr,
    }

    impl<S: PeerSender> MockConsensusFactory<S> {
        fn new(role: RoleType, sender: S, own_address: NodeAddr) -> Self {
            Self { role, sender, own_address }
        }
    }

    impl<S: PeerSender> VPConsensusFactory<MockConsensus<S>> for MockConsensusFactory<S> {
        fn create(self, _: Trusted, _: Trusted, _: PrivateKey) -> MockConsensus<S> {
            MockConsensus::new(self.role, self.sender, self.own_address)
        }
    }

    fn default_replica_config(
        id: NodeId, private_key: PrivateKey, replicas: Trusted, clients: Trusted,
    ) -> ReplicaConfig {
        ReplicaConfigBuilder::new()
            .id(id)
            .private_key(private_key)
            .trusted_replicas(replicas)
            .trusted_clients(clients)
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap()
    }

    fn local_peer(
        addr: NodeAddr, certs: &[CertificateDer<'static>], keys: &[(PrivateKey, PublicKey)],
        idx: usize, hostname_map: HashMap<NodeAddr, String>,
    ) -> Result<QuicPeer, Box<dyn Error>> {
        let (my_cert, my_key) = (&certs[idx], &keys[idx].0);
        QuicPeer::with_single_cert_configs(addr, certs, hostname_map, my_key, my_cert)
    }
}
