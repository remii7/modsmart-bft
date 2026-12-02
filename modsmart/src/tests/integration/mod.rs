mod client_replica_cons_peer;
mod client_replica_peer;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use network::{
    crypto::{
        keygen::{derive_private_public_keys, generate_key_pair},
        signing::{PrivateKey, PublicKey},
    },
    p2p::{
        auth_impl::StandardAuth,
        tcp::{TcpPeer, TcpReceiver, TcpSender},
    },
    trust::Trusted,
};

use crate::{
    client::{Client, config::ClientConfig},
    common::{NodeAddr, NodeId},
    replica::{Replica, config::ReplicaConfig, vpconsensus::VPConsensus},
    state::State,
    tests::common::MockFair,
};

const REPLICA_BASE_PORT: usize = 5000;
const CLIENT_PORT: u16 = 6000;

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_TIMEOUT_BUFFER_SIZE: usize = 256;
const DEFAULT_FAIRNESS_BUF_SIZE: usize = 100;

pub(crate) struct Fixture {
    pub client: Client<TcpSender<StandardAuth>>,
    replica_keys: Vec<(PrivateKey, PublicKey)>,
    client_keys: (PrivateKey, PublicKey),
    replica_addresses: Vec<NodeAddr>,
    client_address: NodeAddr,
    next_replica_id: usize,
}

impl Fixture {
    pub fn new(replica_count: usize) -> Self {
        let _ =
            env_logger::builder().filter_level(log::LevelFilter::Trace).is_test(true).try_init();

        let replica_addresses: Vec<_> = (0..replica_count)
            .map(|i| format!("127.0.0.1:{}", REPLICA_BASE_PORT + i).parse().unwrap())
            .collect();

        let replica_pairs: Vec<_> = (0..replica_count).map(|_| generate_key_pair()).collect();
        let replica_keys: Vec<_> = replica_pairs.iter().map(&derive_private_public_keys).collect();
        let replica_info: Vec<_> =
            replica_addresses.iter().copied().zip(replica_keys.iter().map(|k| k.1)).collect();
        let trusted_replicas = Trusted::new(replica_info);

        let client_pair = generate_key_pair();
        let client_keys = derive_private_public_keys(&client_pair);
        let client_address: SocketAddr = format!("127.0.0.1:{CLIENT_PORT}").parse().unwrap();

        let auth =
            StandardAuth::new(client_keys.0.clone(), client_keys.1, vec![trusted_replicas.clone()]);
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
            next_replica_id: 0,
        }
    }

    pub fn create_replica<S: State, C: VPConsensus>(
        &mut self, state: S, consensus: C,
    ) -> Replica<S, TcpSender<StandardAuth>, TcpReceiver, C> {
        self.create_replica_with_req_timeout(state, consensus, DEFAULT_REQUEST_TIMEOUT)
    }

    pub fn create_replica_with_req_timeout<S: State, C: VPConsensus>(
        &mut self, state: S, consensus: C, request_timeout: Duration,
    ) -> Replica<S, TcpSender<StandardAuth>, TcpReceiver, C> {
        let id = self.next_replica_id;
        assert!(id < self.replica_addresses.len(), "Exceeded replica count");
        self.next_replica_id = id + 1;

        let replicas_info: Vec<_> = self
            .replica_addresses
            .iter()
            .copied()
            .zip(self.replica_keys.iter().map(|p| p.1))
            .collect();

        let trusted_replicas = Trusted::new(replicas_info);
        let trusted_client = Trusted::new(vec![(self.client_address, self.client_keys.1)]);

        let auth = StandardAuth::new(
            self.replica_keys[id].0.clone(),
            self.replica_keys[id].1,
            vec![trusted_replicas.clone(), trusted_client.clone()],
        );
        let peer = TcpPeer::new(self.replica_addresses[id], Arc::new(auth)).unwrap();

        let config = default_replica_config(
            id,
            self.replica_keys[id].0.clone(),
            trusted_replicas,
            trusted_client,
            request_timeout,
        );

        Replica::new(consensus, config, state, peer.into())
    }
}

fn default_replica_config(
    id: NodeId, private_key: PrivateKey, replicas: Trusted, clients: Trusted,
    request_timeout: Duration,
) -> ReplicaConfig {
    ReplicaConfig::builder()
        .id(id)
        .private_key(private_key)
        .trusted_replicas(replicas)
        .trusted_clients(clients)
        .request_timeout(request_timeout)
        .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
        .fairness_predicate(Box::new(MockFair { max_per_batch: DEFAULT_FAIRNESS_BUF_SIZE }))
        .build()
        .unwrap()
}
