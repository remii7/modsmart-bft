use std::sync::Arc;
use std::time::Duration;

use modsmart::{
    consensus::ConsensusManager,
    replica::{Replica, config::ReplicaConfig, fair::Uniform},
};

use crate::{config::SetupParams, faulty::FaultyReplica, model::StateWrapper};
use network::{
    crypto::auth::standard_auth::StandardAuth,
    peer::tcp::{TcpPeer, TcpReceiver, TcpSender},
};

const MAX_BATCH: usize = 10;

enum ReplicaType {
    Correct(Box<Replica<StateWrapper, TcpSender<StandardAuth>, TcpReceiver, ConsensusManager>>),
    Faulty(Box<FaultyReplica<TcpSender<StandardAuth>, TcpReceiver, ConsensusManager>>),
}

pub struct KVBackend {
    stub: ReplicaType,
}

impl KVBackend {
    #[must_use]
    pub fn new(params: SetupParams, replica_type: &str) -> Self {
        let auth = StandardAuth::new(
            params.private_key.clone(),
            vec![params.trusted_clients.clone(), params.trusted_replicas.clone()],
        );
        let public_key = params.private_key.public_key();
        let bind_addr = params.trusted_replicas.addr_by_public_key(&public_key).unwrap();
        let peer = TcpPeer::new(bind_addr, Arc::new(auth)).expect("Failed to create peer");

        let config = ReplicaConfig::builder()
            .private_key(params.private_key)
            .trusted_replicas(params.trusted_replicas)
            .trusted_clients(params.trusted_clients)
            .fairness_predicate(Box::new(Uniform::new(MAX_BATCH)))
            .request_timeout(Duration::from_millis(600))
            .build()
            .expect("Failed to build replica config");

        let stub = match replica_type {
            "replica" => ReplicaType::Correct(Box::new(Replica::new(
                ConsensusManager::new(),
                config,
                StateWrapper::new(),
                peer.into(),
            ))),
            "faulty-replica" => {
                ReplicaType::Faulty(Box::new(FaultyReplica::new(config, peer.into())))
            }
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
