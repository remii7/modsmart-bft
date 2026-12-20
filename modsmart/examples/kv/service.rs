use std::sync::Arc;
use std::time::Duration;

use modsmart::{
    consensus::ConsensusManager,
    replica::{Replica, config::ReplicaConfig, fair::Uniform},
};

use crate::{config::SetupParams, faulty::FaultyReplica, model::StateWrapper};
use network::{
    crypto::auth::standard_auth::StandardAuth,
    peer::{
        config::PeerConfig,
        tcp::{TcpPeer, TcpReceiver, TcpSender},
    },
};

const MAX_BATCH: usize = 10;

enum ReplicaType {
    Correct(Box<Replica<StandardAuth, StateWrapper, TcpSender, TcpReceiver, ConsensusManager>>),
    Faulty(Box<FaultyReplica<StandardAuth, TcpSender, TcpReceiver, ConsensusManager>>),
}

pub struct KVBackend {
    service: ReplicaType,
}

impl KVBackend {
    #[must_use]
    pub fn new(params: &SetupParams, replica_type: &str) -> Self {
        let auth = StandardAuth::new(
            params.private_key.clone(),
            params.trusted_clients.clone(),
            params.trusted_replicas.clone(),
        );
        let auth = Arc::new(auth);
        let public_key = params.private_key.public_key();
        let bind_addr = params.trusted_replicas.addr_by_public_key(&public_key).unwrap();

        let peer_config =
            PeerConfig::builder().bind_addr(bind_addr).authenticator(auth.clone()).build().unwrap();
        let peer = TcpPeer::new(&peer_config).unwrap_or_else(|e| panic!("{e}"));

        let replica_config = ReplicaConfig::builder()
            .authenticator(auth)
            .fairness_predicate(Box::new(Uniform::new(MAX_BATCH)))
            .request_timeout(Duration::from_millis(600))
            .build()
            .unwrap_or_else(|e| panic!("{e}"));

        let service = match replica_type {
            "replica" => ReplicaType::Correct(Box::new(Replica::new(
                ConsensusManager::new(),
                replica_config,
                StateWrapper::new(),
                peer.into(),
            ))),
            "faulty-replica" => {
                ReplicaType::Faulty(Box::new(FaultyReplica::new(replica_config, peer.into())))
            }
            _ => panic!("Unexpected replica type"),
        };

        Self { service }
    }

    pub async fn run(self) {
        match self.service {
            ReplicaType::Correct(mut replica) => replica.listen().await,
            ReplicaType::Faulty(mut faulty_replica) => faulty_replica.listen().await,
        }
    }
}
