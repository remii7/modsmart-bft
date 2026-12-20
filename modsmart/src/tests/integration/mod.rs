mod client_replica_cons_peer;
mod client_replica_peer;

use std::{sync::Arc, time::Duration};

use itertools::Itertools;
use network::{
    crypto::{
        auth::standard_auth::StandardAuth,
        keygen::{derive_private_public_keys, generate_key_pair},
        signing::PrivateKey,
    },
    peer::{
        config::PeerConfig,
        tcp::{TcpPeer, TcpReceiver, TcpSender},
    },
    trust::{NodeId, Trusted},
};
use tokio::sync::Semaphore;

use crate::{
    client::{
        Client,
        config::{ClientConfig, ClientConfigBuilder},
    },
    replica::{
        Replica,
        config::{ReplicaConfig, ReplicaConfigBuilder},
        vpconsensus::VPConsensus,
    },
    state::State,
    tests::common::MockFair,
};

const REPLICA_BASE_PORT: usize = 5000;
const CLIENT_BASE_PORT: usize = 6000;

const DEFAULT_CLIENT_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;
const DEFAULT_PEER_CHANNEL_SIZE: usize = Semaphore::MAX_PERMITS;

pub(crate) struct Fixture {
    trusted_replicas: Trusted,
    trusted_clients: Trusted,
    replica_signers: Vec<PrivateKey>,
    client_signers: Vec<PrivateKey>,
    next_replica_id: usize,
    next_client_id: usize,
}

impl Fixture {
    pub fn new(client_count: usize, replica_count: usize) -> Self {
        let _ =
            env_logger::builder().filter_level(log::LevelFilter::Trace).is_test(true).try_init();

        let (replica_signers, trusted_replicas) = build_trusted(replica_count, REPLICA_BASE_PORT);
        let (client_signers, trusted_clients) = build_trusted(client_count, CLIENT_BASE_PORT);

        Fixture {
            replica_signers,
            client_signers,
            trusted_replicas,
            trusted_clients,
            next_replica_id: 0,
            next_client_id: 0,
        }
    }

    // Could become useful again in the future
    #[allow(dead_code)]
    pub fn create_client(&mut self) -> Client<StandardAuth, TcpSender> {
        self.create_client_with_config(Self::base_client_config())
    }

    pub fn create_client_with_config(
        &mut self, config: ClientConfigBuilder<StandardAuth>,
    ) -> Client<StandardAuth, TcpSender> {
        let id = self.get_next_client_id();
        let private_key = self.client_signers[id].clone();
        let addr = self.trusted_clients.addr_by_id(id).unwrap();
        let auth =
            StandardAuth::new(private_key.clone(), Trusted::empty(), self.trusted_replicas.clone());
        let auth = Arc::new(auth);
        let peer_config = PeerConfig::builder()
            .bind_addr(addr)
            .authenticator(auth.clone())
            .channel_size(DEFAULT_PEER_CHANNEL_SIZE)
            .build()
            .unwrap();
        let peer = TcpPeer::new(&peer_config).unwrap();

        let client_config = config.authenticator(auth).build().unwrap();
        Client::new(peer.into(), client_config)
    }

    pub fn create_replica<S: State, C: VPConsensus>(
        &mut self, state: S, consensus: C,
    ) -> Replica<StandardAuth, S, TcpSender, TcpReceiver, C> {
        self.create_replica_with_config(state, consensus, Self::base_replica_config())
    }

    pub fn create_replica_with_config<S: State, C: VPConsensus>(
        &mut self, state: S, consensus: C, config: ReplicaConfigBuilder<StandardAuth>,
    ) -> Replica<StandardAuth, S, TcpSender, TcpReceiver, C> {
        let id = self.get_next_replica_id();
        let private_key = self.replica_signers[id].clone();
        let auth = StandardAuth::new(
            private_key.clone(),
            self.trusted_clients.clone(),
            self.trusted_replicas.clone(),
        );
        let auth = Arc::new(auth);
        let addr = self.trusted_replicas.addr_by_id(id).unwrap();
        let peer_config = PeerConfig::builder()
            .bind_addr(addr)
            .authenticator(auth.clone())
            .channel_size(DEFAULT_PEER_CHANNEL_SIZE)
            .build()
            .unwrap();
        let peer = TcpPeer::new(&peer_config).unwrap();
        let replica_config = config.authenticator(auth).build().unwrap();

        Replica::new(consensus, replica_config, state, peer.into())
    }

    fn base_client_config() -> ClientConfigBuilder<StandardAuth> {
        ClientConfig::builder().timeout(DEFAULT_CLIENT_TIMEOUT)
    }

    fn base_replica_config() -> ReplicaConfigBuilder<StandardAuth> {
        ReplicaConfig::builder()
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(Box::new(MockFair { max_per_batch: DEFAULT_FAIRNESS_BUF_SIZE }))
    }

    fn get_next_replica_id(&mut self) -> NodeId {
        let id = self.next_replica_id;
        assert!(id < self.trusted_replicas.len(), "Exceeded replica count");
        self.next_replica_id = id + 1;
        id
    }

    fn get_next_client_id(&mut self) -> NodeId {
        let id = self.next_client_id;
        assert!(id < self.trusted_clients.len(), "Exceeded client count");
        self.next_client_id = id + 1;
        id
    }
}

fn build_trusted(n: usize, base_port: usize) -> (Vec<PrivateKey>, Trusted) {
    let addresses: Vec<_> =
        (0..n).map(|i| format!("127.0.0.1:{}", base_port + i).parse().unwrap()).collect();
    let keys: Vec<_> =
        (0..n).map(|_| generate_key_pair()).map(|p| derive_private_public_keys(&p)).collect();
    let signers: Vec<_> = keys.iter().sorted_by_key(|k| k.1).map(|k| k.0.clone()).collect();
    let info: Vec<_> = addresses.iter().copied().zip(keys.iter().map(|k| k.1)).collect();
    (signers, Trusted::new(info))
}
