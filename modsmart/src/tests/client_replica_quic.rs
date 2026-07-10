use std::{sync::Arc, time::Duration};

use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};

use crate::{
    node::state::MockState,
    tests::{
        client_replica_quic::fixture::{
            DECISION_CHANNEL_SIZE, DEFAULT_REPLICA_COUNT, Fixture, setup_correct_replicas_for_echo,
        },
        common::{assert_tasks_do_not_panic, derive_private_public_keys},
    },
    vpconsensus::{Decision, MockVPConsensus},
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
async fn receive_expected_reply_with_half_the_replicas_unresponsive() {
    let (mut fixture, tasks) = setup_correct_replicas_for_echo(DEFAULT_REPLICA_COUNT / 2).await;
    // Not spawning the other 2 replicas in order to make them seem "dead"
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
    let mut state = MockState::new();
    let mut consensus = MockVPConsensus::new();
    let (_, rx) = mpsc::channel(DECISION_CHANNEL_SIZE);
    consensus.expect_rx_decision().return_var(rx);
    consensus.expect_propose().returning(move |_, _, _| log::error!("Doing nothing"));
    consensus.expect_timeout().return_once(move |_, _| log::error!("Doing nothing"));
    state.expect_execute().return_once(<[u8]>::to_vec);

    let mut replica = fixture.create_replica(state, consensus);
    set.spawn(async move {
        replica.0.listen().await;
    });

    // To simulate a consensus not being reached right away, replicas will save the batch for when
    // the sync phase ends, at which point a Decision will be created with the new leader on
    // VP-Timeout (or at least this is what I expect will happen using a proper consensus protocol).
    for id in 1..DEFAULT_REPLICA_COUNT {
        let mut state = MockState::new();
        let mut consensus = MockVPConsensus::new();
        let key = derive_private_public_keys(&fixture.replica_pairs[id]).0;

        let pending_requests = Arc::new(Mutex::new(None));
        let pending = pending_requests.clone();

        let (tx, rx) = mpsc::channel(DECISION_CHANNEL_SIZE);
        consensus.expect_rx_decision().return_var(rx);
        consensus.expect_propose().returning(move |_, _, batch| {
            let reqs: Vec<_> = batch.into_iter().cloned().collect();
            let pending_ = pending.clone();
            tokio::spawn(async move {
                pending_.lock().await.replace(reqs);
            });
        });
        consensus.expect_timeout().return_once(move |instance, _| {
            let tx_ = tx.clone();
            let key_ = key.clone();
            let pending_ = pending_requests.clone();
            tokio::spawn(async move {
                let values = pending_.lock().await.take().unwrap();
                let _ = tx_.send(Decision::new(id, values, instance, &key_).unwrap()).await;
            });
        });

        state.expect_execute().return_once(<[u8]>::to_vec);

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

mod fixture {
    use std::{
        error::Error,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    use quinn::rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use rcgen::KeyPair;
    use tokio::{sync::mpsc, task::JoinSet};

    use crate::{
        client::{Client, ClientConfigBuilder},
        node::{
            config::{ReplicaConfig, ReplicaConfigBuilder},
            replica::Replica,
            state::MockState,
        },
        p2p::{
            peer::{Contact, Peer},
            quic::QuicPeer,
        },
        tests::common::{derive_certs, derive_private_public_keys, generate_key_pair, mock_fair},
        trust::Trusted,
        types::ReplicaAddr,
        vpconsensus::{Decision, MockVPConsensus},
    };

    pub(crate) const DEFAULT_REPLICA_COUNT: usize = 4;
    const REPLICA_BASE_PORT: u16 = 5000;

    const CLIENT_PORT: u16 = 6000;
    const CLIENT_RECV_TIMEOUT: Duration = Duration::from_secs(2);

    const HOSTNAME: &str = "localhost";
    const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

    const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
    const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
    const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;
    pub(crate) const DECISION_CHANNEL_SIZE: usize = 32;

    pub async fn setup_correct_replicas_for_echo(correct: usize) -> (Fixture, JoinSet<()>) {
        let mut fixture = Fixture::new(DEFAULT_REPLICA_COUNT);
        let mut set = JoinSet::new();

        for id in 0..correct {
            let mut state = MockState::new();
            let mut consensus = MockVPConsensus::new();
            let key = derive_private_public_keys(&fixture.replica_pairs[id]).0;

            let (consensus_to_replica, rx) = mpsc::channel(DECISION_CHANNEL_SIZE);
            consensus.expect_rx_decision().return_var(rx);
            consensus.expect_propose().return_once(move |instance, _, batch| {
                let reqs: Vec<_> = batch.into_iter().cloned().collect();
                tokio::spawn(async move {
                    let decision = Decision::new(id, reqs, instance, &key).unwrap();
                    let _ = consensus_to_replica.send(decision).await;
                });
            });

            state.expect_execute().return_once(<[u8]>::to_vec);

            let mut replica = fixture.create_replica(state, consensus);
            set.spawn(async move {
                replica.0.listen().await;
            });
        }
        (fixture, set)
    }

    pub(crate) struct Fixture {
        pub client: Client<QuicPeer>,
        pub replica_pairs: Vec<KeyPair>,
        client_pair: KeyPair,
        r_r_contacts: Vec<Contact>,
        c_r_contacts: Vec<Contact>,
        client_contact: Contact,
        last_replica_id: usize,
    }

    impl Fixture {
        pub fn new(replica_count: usize) -> Self {
            let _ = env_logger::builder()
                .filter_level(log::LevelFilter::Trace)
                .is_test(true)
                .try_init();

            let r_r_addresses: Vec<_> = (0..replica_count)
                .map(|i| ReplicaAddr::new(IpAddr::V4(HOST), REPLICA_BASE_PORT + (i as u16 * 2)))
                .collect();
            let c_r_addresses: Vec<_> = (0..replica_count)
                .map(|i| ReplicaAddr::new(IpAddr::V4(HOST), REPLICA_BASE_PORT + (i as u16 * 2) + 1))
                .collect();

            let replica_pairs: Vec<_> = (0..replica_count).map(|_| generate_key_pair()).collect();
            let replica_keys: Vec<_> =
                replica_pairs.iter().map(&derive_private_public_keys).collect();
            let client_pair = generate_key_pair();
            let (client_priv_key, _) = derive_private_public_keys(&client_pair);

            let r_r_contacts: Vec<_> =
                r_r_addresses.iter().map(|a| Contact::new(*a, HOSTNAME.to_string())).collect();
            let c_r_contacts: Vec<_> =
                c_r_addresses.iter().map(|a| Contact::new(*a, HOSTNAME.to_string())).collect();

            let client_plus_replica_certs: Vec<_> = (0..1)
                .map(|_| derive_certs(&client_pair))
                .chain(replica_pairs.iter().map(|p| derive_certs(p)))
                .collect();
            let peer = local_peer(CLIENT_PORT, &client_plus_replica_certs, 0).unwrap();
            let client_config = ClientConfigBuilder::new()
                .private_key(client_priv_key)
                .recv_timeout(CLIENT_RECV_TIMEOUT)
                .build()
                .unwrap();
            let client_contact = Contact::new(peer.address(), HOSTNAME.to_string());
            let c_r_contacts_with_keys: Vec<_> =
                c_r_contacts.iter().cloned().zip(replica_keys.iter().map(|k| k.1)).collect();

            let client =
                Client::new(Trusted::new(c_r_contacts_with_keys.clone()), peer, client_config);

            Fixture {
                client,
                replica_pairs,
                client_pair,
                r_r_contacts,
                c_r_contacts,
                client_contact,
                last_replica_id: 0,
            }
        }

        pub fn create_replica(
            &mut self, state: MockState, consensus: MockVPConsensus,
        ) -> FixtureReplica {
            let id = self.last_replica_id;
            assert!(
                id < self.replica_pairs.len(),
                "Exceeded REPLICA_ID_COUNT ({DEFAULT_REPLICA_COUNT})"
            );
            self.last_replica_id = id + 1;
            FixtureReplica::new(
                id,
                state,
                consensus,
                &self.r_r_contacts,
                &self.c_r_contacts,
                &self.client_contact,
                &self.replica_pairs,
                &self.client_pair,
            )
        }
    }

    pub(crate) struct FixtureReplica(pub Replica<MockState, QuicPeer, MockVPConsensus>);

    impl FixtureReplica {
        fn new(
            id: usize, state: MockState, consensus: MockVPConsensus, r_r_contacts: &[Contact],
            c_r_contacts: &[Contact], client_contact: &Contact, replica_pairs: &[KeyPair],
            client_pair: &KeyPair,
        ) -> Self {
            let keys: Vec<_> = replica_pairs.iter().map(&derive_private_public_keys).collect();
            // All replicas' certs for replica_interface
            let certs: Vec<_> = replica_pairs.iter().map(&derive_certs).collect();
            // Own cert + client's cert for client_interface
            let own_cert_plus_client =
                vec![derive_certs(&replica_pairs[id]), derive_certs(client_pair)];

            let replica_comm = local_peer(r_r_contacts[id].address.port(), &certs, id).unwrap();
            let client_comm =
                local_peer(c_r_contacts[id].address.port(), &own_cert_plus_client, 0).unwrap();
            let replica_contacts_with_keys: Vec<_> =
                r_r_contacts.iter().cloned().zip(keys.iter().map(|p| p.1)).collect();
            let client_keys = derive_private_public_keys(client_pair);

            FixtureReplica(Replica::new(
                id,
                Trusted::new(replica_contacts_with_keys),
                Trusted::new(vec![(client_contact.clone(), client_keys.1)]),
                default_replica_config(),
                state,
                replica_comm,
                client_comm,
                consensus,
            ))
        }
    }

    fn default_replica_config() -> ReplicaConfig {
        ReplicaConfigBuilder::new()
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(mock_fair(DEFAULT_FAIRNESS_BUF_SIZE))
            .build()
            .unwrap()
    }

    fn local_peer(
        port: u16, certs: &Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>, idx: usize,
    ) -> Result<QuicPeer, Box<dyn Error>> {
        let addr = SocketAddr::new(IpAddr::V4(HOST), port);
        let roots = {
            let mut out = rustls::RootCertStore::empty();
            for (cert, _) in certs {
                let _ = out.add(cert.clone());
            }
            out
        };
        let server_config = quinn::ServerConfig::with_single_cert(
            vec![certs[idx].0.clone()],
            PrivateKeyDer::from(certs[idx].1.clone_key()),
        )
        .unwrap();
        let client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        QuicPeer::new(addr, server_config, client_config)
    }
}
