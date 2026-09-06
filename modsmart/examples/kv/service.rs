use std::time::Duration;

use itertools::Itertools;
use modsmart::consensus::ConsensusManager;
use modsmart::replica::{
    Replica,
    config::{FairnessPredicate, ReplicaConfigBuilder},
};

use crate::faulty::FaultyReplica;
use crate::{config::SetupParams, model::StateWrapper};
use network::p2p::quic::{QuicPeer, QuicSender, SimpleReceiver};

const MAX_BATCH: usize = 10;

enum ReplicaType {
    Correct(Replica<StateWrapper, QuicSender, SimpleReceiver, ConsensusManager<QuicSender>>),
    Faulty(FaultyReplica<QuicSender, SimpleReceiver, ConsensusManager<QuicSender>>),
}

pub struct KVBackend {
    stub: ReplicaType,
}

impl KVBackend {
    #[must_use]
    pub fn new(params: SetupParams, id: usize, replica_type: &str) -> Self {
        assert!(id < params.trusted_replicas.len());
        let (bind_addr, my_cert) =
            (params.trusted_replicas.addr(id).unwrap(), params.trusted_replicas.cert(id).unwrap());
        let certs: Vec<_> = params
            .trusted_replicas
            .certs()
            .iter()
            .cloned()
            .chain(params.trusted_clients.certs().iter().cloned())
            .collect();
        let peer = QuicPeer::with_single_cert_configs(
            bind_addr,
            &certs,
            params.hostname_map,
            &params.private_key,
            my_cert,
        )
        .expect("Failed to create peer");

        let replica_config = ReplicaConfigBuilder::new()
            .id(id)
            .private_key(params.private_key)
            .fairness_predicate(uniform(MAX_BATCH))
            .request_timeout(Duration::from_millis(600))
            .build()
            .unwrap();

        let (sender, receiver) = peer.into();
        let consensus = ConsensusManager::new(
            sender.clone(),
            params.trusted_replicas.clone(),
            params.trusted_clients.clone(),
            replica_config.private_key.clone(),
        );

        let replica = match replica_type {
            "replica" => ReplicaType::Correct(Replica::new(
                params.trusted_replicas,
                params.trusted_clients,
                consensus,
                replica_config,
                StateWrapper::new(),
                (sender, receiver),
            )),
            "faulty-replica" => ReplicaType::Faulty(FaultyReplica::new(
                params.trusted_replicas,
                params.trusted_clients,
                replica_config,
                (sender, receiver),
            )),
            _ => panic!("Unexpected replica type"),
        };

        Self { stub: replica }
    }

    pub async fn run(self) {
        match self.stub {
            ReplicaType::Correct(mut replica) => replica.listen().await,
            ReplicaType::Faulty(mut faulty_replica) => faulty_replica.listen().await,
        }
    }
}

fn uniform(max_batch: usize) -> Box<dyn FairnessPredicate> {
    assert!(max_batch > 0);
    Box::new(move |to_order| {
        let by_client = to_order.keys().copied().into_group_map_by(|id| id.0);
        let max_per_client = (max_batch / by_client.len()).max(1);
        by_client
            .into_values()
            .flat_map(|v| v.into_iter().take(max_per_client))
            .take(max_batch)
            .collect()
    })
}
