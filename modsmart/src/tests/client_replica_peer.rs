use std::time::Duration;

use tokio::{task::JoinSet, time::timeout};

use crate::{
    state::MockState,
    tests::{
        client_replica_peer::fixture::{DEFAULT_REPLICA_COUNT, Fixture, RoleType},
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
    use std::{error::Error, mem, net::SocketAddr, sync::Arc, time::Duration};

    use bytes::Bytes;
    use network::{
        crypto::{
            keygen::{derive_private_public_keys, generate_key_pair},
            signing::{PrivateKey, PublicKey, Signable},
        },
        p2p::{
            auth_impl::StandardAuth,
            tcp::{TcpPeer, TcpReceiver, TcpSender},
        },
        trust::Trusted,
    };
    use serde::{Deserialize, Serialize};
    use serde_wrapper::serialize;

    use crate::{
        client::{Client, config::ClientConfig},
        common::{ConsensusInstance, NodeAddr, NodeId},
        replica::{
            Replica,
            config::ReplicaConfig,
            context::ReplicaContext,
            vpconsensus::{Decision, ProtocolMessage, VPConsensus, test::MockProof},
        },
        request::RequestId,
        state::MockState,
        tests::common::MockFair,
    };

    pub(crate) const DEFAULT_REPLICA_COUNT: usize = 4;
    const REPLICA_BASE_PORT: usize = 5000;

    const CLIENT_PORT: u16 = 6000;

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

    pub(crate) struct MockConsensus {
        role: RoleType,
        own_address: NodeAddr,
        // Used in the regency change test by RegencyChangeCorrectReplica
        pending: Vec<RequestId>,
        deciding: bool,
        instance: ConsensusInstance,
    }

    impl MockConsensus {
        pub(crate) fn new(role: RoleType, own_address: NodeAddr) -> Self {
            Self { role, own_address, pending: Vec::new(), deciding: false, instance: 1 }
        }
    }

    impl VPConsensus for MockConsensus {
        // Dirty shortcut so that decisions can be created in propose() and timeout()
        type Protocol = FakeProtocol;
        type Proof = MockProof;

        fn verify_proof(
            &self, _: &Decision, proof: &Self::Proof, _: &Trusted,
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
            ctx: ReplicaContext<'_, Self::Proof>,
        ) {
            self.deciding = true;
            match self.role {
                RoleType::Echo => {
                    let decision = Decision::new(ctx.requests.get_by_id(&batch), self.instance);
                    let proto = FakeProtocol((decision, MockProof::Valid));
                    ctx.sender.send(self.own_address, Bytes::from(serialize(&proto).unwrap()));
                }
                RoleType::RegencyChangeFaultyLeader => {
                    log::error!("Faulty leader: ignoring propose");
                }
                RoleType::RegencyChangeCorrectReplica => {
                    mem::swap(&mut self.pending, &mut batch);
                }
            }
        }

        fn timeout(&mut self, instance: ConsensusInstance, ctx: ReplicaContext<'_, Self::Proof>) {
            match self.role {
                RoleType::Echo => {}
                RoleType::RegencyChangeFaultyLeader => {
                    log::error!("Faulty leader: ignoring timeout");
                }
                RoleType::RegencyChangeCorrectReplica => {
                    let ids = mem::take(&mut self.pending);
                    let decision = Decision::new(ctx.requests.get_by_id(&ids), instance);
                    let proto = FakeProtocol((decision, MockProof::Valid));
                    ctx.sender.send(self.own_address, Bytes::from(serialize(&proto).unwrap()));
                }
            }
        }

        fn finalize_instance_of(&mut self, _: &Decision) {}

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
        pub client: Client<TcpSender<StandardAuth>>,
        replica_keys: Vec<(PrivateKey, PublicKey)>,
        client_keys: (PrivateKey, PublicKey),
        replica_addresses: Vec<NodeAddr>,
        client_address: NodeAddr,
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
            let replica_info: Vec<_> =
                replica_addresses.iter().copied().zip(replica_keys.iter().map(|k| k.1)).collect();
            let trusted_replicas = Trusted::new(replica_info);

            let client_pair = generate_key_pair();
            let client_keys = derive_private_public_keys(&client_pair);
            let client_address: SocketAddr = format!("127.0.0.1:{CLIENT_PORT}").parse().unwrap();

            let auth = StandardAuth::new(client_keys.0.clone(), vec![trusted_replicas.clone()]);
            let peer = TcpPeer::new(client_address, Arc::new(auth)).unwrap();

            let client_config = ClientConfig::builder()
                .id(0)
                .private_key(client_keys.0.clone())
                .trusted_replicas(trusted_replicas)
                .build()
                .unwrap();
            let client = Client::new(peer.into(), client_config);

            Fixture {
                client,
                replica_keys,
                client_keys,
                replica_addresses,
                client_address,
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
        pub Replica<MockState, TcpSender<StandardAuth>, TcpReceiver, MockConsensus>,
    );

    impl FixtureReplica {
        fn new(id: usize, state: MockState, role: RoleType, fixture: &Fixture) -> Self {
            let replicas_info: Vec<_> = fixture
                .replica_addresses
                .iter()
                .copied()
                .zip(fixture.replica_keys.iter().map(|p| p.1))
                .collect();
            let consensus = MockConsensus::new(role, fixture.replica_addresses[id]);

            let trusted_replicas = Trusted::new(replicas_info);
            let trusted_client =
                Trusted::new(vec![(fixture.client_address, fixture.client_keys.1)]);

            let auth = StandardAuth::new(
                fixture.replica_keys[id].0.clone(),
                vec![trusted_replicas.clone(), trusted_client.clone()],
            );
            let peer = TcpPeer::new(fixture.replica_addresses[id], Arc::new(auth)).unwrap();

            let config = default_replica_config(
                id,
                fixture.replica_keys[id].0.clone(),
                trusted_replicas,
                trusted_client,
            );

            FixtureReplica(Replica::new(consensus, config, state, peer.into()))
        }
    }

    fn default_replica_config(
        id: NodeId, private_key: PrivateKey, replicas: Trusted, clients: Trusted,
    ) -> ReplicaConfig {
        ReplicaConfig::builder()
            .id(id)
            .private_key(private_key)
            .trusted_replicas(replicas)
            .trusted_clients(clients)
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(Box::new(MockFair { max_per_batch: DEFAULT_FAIRNESS_BUF_SIZE }))
            .build()
            .unwrap()
    }
}
