mod client_replica_cons_peer;
mod client_replica_peer;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use network::{
    crypto::{
        keygen::{derive_private_public_keys, generate_key_pair},
        signing::PrivateKey,
    },
    p2p::{
        auth_impl::StandardAuth,
        tcp::{TcpPeer, TcpReceiver, TcpSender},
    },
    trust::Trusted,
};

use crate::{
    client::{Client, config::ClientConfig},
    common::NodeId,
    replica::{
        Replica,
        config::{ReplicaConfig, ReplicaConfigBuilder},
        vpconsensus::VPConsensus,
    },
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
    trusted_replicas: Trusted,
    trusted_client: Trusted,
    replica_signers: Vec<PrivateKey>,
    next_replica_id: usize,
}

impl Fixture {
    pub fn new(replica_count: usize) -> Self {
        let _ =
            env_logger::builder().filter_level(log::LevelFilter::Trace).is_test(true).try_init();

        let replica_addresses: Vec<_> = (0..replica_count)
            .map(|i| format!("127.0.0.1:{}", REPLICA_BASE_PORT + i).parse().unwrap())
            .collect();

        let replica_keys: Vec<_> = (0..replica_count)
            .map(|_| generate_key_pair())
            .map(|p| derive_private_public_keys(&p))
            .collect();
        let replica_signers: Vec<_> = replica_keys.iter().map(|k| k.0.clone()).collect();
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
            .private_key(client_keys.0.clone())
            .trusted_replicas(trusted_replicas.clone())
            .build()
            .unwrap();
        let client = Client::new(peer.into(), client_config);
        let trusted_client = Trusted::new(vec![(client_address, client_keys.1)]);

        Fixture { client, replica_signers, trusted_replicas, trusted_client, next_replica_id: 0 }
    }

    pub fn create_replica<S: State, C: VPConsensus>(
        &mut self, state: S, consensus: C,
    ) -> Replica<S, TcpSender<StandardAuth>, TcpReceiver, C> {
        self.create_replica_with_config(state, consensus, self.base_config())
    }

    pub fn create_replica_with_config<S: State, C: VPConsensus>(
        &mut self, state: S, consensus: C, config: ReplicaConfigBuilder,
    ) -> Replica<S, TcpSender<StandardAuth>, TcpReceiver, C> {
        let id = self.get_next_id();
        let auth = StandardAuth::new(
            self.replica_signers[id].clone(),
            self.replica_signers[id].public_key(),
            vec![self.trusted_replicas.clone(), self.trusted_client.clone()],
        );
        let addr = self.trusted_replicas.addr_by_id(id).unwrap();
        let peer = TcpPeer::new(addr, Arc::new(auth)).unwrap();
        let config = config.id(id).private_key(self.replica_signers[id].clone()).build().unwrap();

        Replica::new(consensus, config, state, peer.into())
    }

    pub fn base_config(&self) -> ReplicaConfigBuilder {
        ReplicaConfig::builder()
            .trusted_replicas(self.trusted_replicas.clone())
            .trusted_clients(self.trusted_client.clone())
            .request_timeout(DEFAULT_REQUEST_TIMEOUT)
            .timeout_buffer_size(DEFAULT_TIMEOUT_BUFFER_SIZE)
            .fairness_predicate(Box::new(MockFair { max_per_batch: DEFAULT_FAIRNESS_BUF_SIZE }))
    }

    fn get_next_id(&mut self) -> NodeId {
        let id = self.next_replica_id;
        assert!(id < self.trusted_replicas.len(), "Exceeded replica count");
        self.next_replica_id = id + 1;
        id
    }
}
