mod client_replica_cons_peer;
mod client_replica_peer;

use std::{sync::Arc, time::Duration};

use itertools::Itertools;
use network::{
    crypto::{
        keygen::{derive_private_public_keys, generate_key_pair},
        signing::PrivateKey,
    },
    p2p::{
        auth_impl::StandardAuth,
        tcp::{TcpPeer, TcpReceiver, TcpSender},
    },
    trust::{NodeId, Trusted},
};

use crate::{
    client::{Client, config::ClientConfig},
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

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;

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

    pub fn create_client(&mut self) -> Client<TcpSender<StandardAuth>> {
        let id = self.get_next_client_id();
        let private_key = self.client_signers[id].clone();
        let auth = StandardAuth::new(private_key.clone(), vec![self.trusted_replicas.clone()]);
        let addr = self.trusted_clients.addr_by_id(id).unwrap();
        let peer = TcpPeer::new(addr, Arc::new(auth)).unwrap();

        let client_config = ClientConfig::builder()
            .private_key(private_key)
            .trusted_replicas(self.trusted_replicas.clone())
            .build()
            .unwrap();
        Client::new(peer.into(), client_config)
    }

    pub fn create_replica<S: State, C: VPConsensus>(
        &mut self, state: S, consensus: C,
    ) -> Replica<S, TcpSender<StandardAuth>, TcpReceiver, C> {
        self.create_replica_with_config(state, consensus, self.base_config())
    }

    pub fn create_replica_with_config<S: State, C: VPConsensus>(
        &mut self, state: S, consensus: C, config: ReplicaConfigBuilder,
    ) -> Replica<S, TcpSender<StandardAuth>, TcpReceiver, C> {
        let id = self.get_next_replica_id();
        let private_key = self.replica_signers[id].clone();
        let auth = StandardAuth::new(
            private_key.clone(),
            vec![self.trusted_replicas.clone(), self.trusted_clients.clone()],
        );
        let addr = self.trusted_replicas.addr_by_id(id).unwrap();
        let peer = TcpPeer::new(addr, Arc::new(auth)).unwrap();
        let config = config.private_key(private_key).build().unwrap();

        Replica::new(consensus, config, state, peer.into())
    }

    pub fn base_config(&self) -> ReplicaConfigBuilder {
        ReplicaConfig::builder()
            .trusted_replicas(self.trusted_replicas.clone())
            .trusted_clients(self.trusted_clients.clone())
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
