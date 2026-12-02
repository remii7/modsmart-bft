use std::sync::Arc;
use std::time::Duration;

use modsmart::{
    consensus::ConsensusManager,
    replica::{Replica, config::ReplicaConfig, fair::Uniform},
};

use crate::{config::SetupParams, faulty::FaultyReplica, model::StateWrapper};
use network::p2p::{
    auth_impl::StandardAuth,
    tcp::{TcpPeer, TcpReceiver, TcpSender},
};

const MAX_BATCH: usize = 10;

enum ReplicaType {
    Correct(Replica<StateWrapper, TcpSender<StandardAuth>, TcpReceiver, ConsensusManager>),
    Faulty(FaultyReplica<TcpSender<StandardAuth>, TcpReceiver, ConsensusManager>),
}

pub struct KVBackend {
    stub: ReplicaType,
}

impl KVBackend {
    #[must_use]
    pub fn new(params: SetupParams, id: usize, replica_type: &str) -> Self {
        assert!(id < params.trusted_replicas.len());

        let auth = StandardAuth::new(
            params.private_key.clone(),
            *params.trusted_replicas.public_key_by_id(id).unwrap(),
            vec![params.trusted_clients.clone(), params.trusted_replicas.clone()],
        );
        let bind_addr = params.trusted_replicas.addr_by_id(id).unwrap();
        let peer = TcpPeer::new(bind_addr, Arc::new(auth)).expect("Failed to create peer");

        let config = ReplicaConfig::builder()
            .id(id)
            .private_key(params.private_key)
            .trusted_replicas(params.trusted_replicas)
            .trusted_clients(params.trusted_clients)
            .fairness_predicate(Box::new(Uniform::new(MAX_BATCH)))
            .request_timeout(Duration::from_millis(600))
            .build()
            .expect("Failed to build replica config");

        let stub = match replica_type {
            "replica" => ReplicaType::Correct(Replica::new(
                ConsensusManager::new(),
                config,
                StateWrapper::new(),
                peer.into(),
            )),
            "faulty-replica" => ReplicaType::Faulty(FaultyReplica::new(config, peer.into())),
            _ => panic!("Unexpected replica type"),
        };

        Self { stub }
    }

    pub async fn run(self) {
        match self.stub {
            ReplicaType::Correct(mut replica) => replica.listen().await,
            ReplicaType::Faulty(mut faulty_replica) => faulty_replica.listen().await,
        }
    }
}
