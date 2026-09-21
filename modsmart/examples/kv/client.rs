use std::{error::Error, time::Duration};

use modsmart::{
    client::{Client, config::ClientConfig},
    common::Sequence,
    state::CommandResult,
};

use network::p2p::quic::{QuicPeer, QuicSender};
use serde_wrapper::{deserialize, serialize};
use tokio::time::timeout;

use crate::{
    config::SetupParams,
    model::{KVCommand, KVResult},
};

const RECV_TIMEOUT: Duration = Duration::from_secs(3);

pub struct KVClient {
    stub: Client<QuicSender>,
}

impl KVClient {
    #[must_use]
    pub fn new(params: SetupParams, id: usize) -> Self {
        assert!(id < params.trusted_clients.len());

        let (bind_addr, my_cert) =
            (params.trusted_clients.addr(id).unwrap(), params.trusted_clients.cert(id).unwrap());
        let client_plus_replica_certs: Vec<_> = std::iter::once(())
            .map(|()| my_cert.clone())
            .chain(params.trusted_replicas.certs().iter().cloned())
            .collect();
        let peer = QuicPeer::with_single_cert_configs(
            bind_addr,
            &client_plus_replica_certs,
            params.hostname_map,
            &params.private_key,
            my_cert,
        )
        .expect("Failed to create peer");

        let client_config = ClientConfig::builder()
            .id(id)
            .private_key(params.private_key)
            .trusted_replicas(params.trusted_replicas)
            .build()
            .expect("Failed to create client config");
        let stub = Client::new(peer.into(), client_config);

        Self { stub }
    }

    async fn try_recv(
        &mut self,
    ) -> Result<(Sequence, CommandResult), Box<dyn Error + Send + Sync>> {
        match timeout(RECV_TIMEOUT, self.stub.recv_result()).await {
            Ok(Some(v)) => Ok(v),
            Ok(None) => Err("Closed".into()),
            Err(_) => Err("Request timed out".into()),
        }
    }

    pub async fn put(
        &mut self, key: &str, value: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let req = serialize(&KVCommand::Put { key: key.to_string(), value: value.to_string() })?;
        let _ = self.stub.invoke(req);
        let (_, result) = self.try_recv().await?;
        match deserialize(&result)? {
            KVResult::Ok => Ok(()),
            KVResult::Err(e) => Err(e.into()),
            KVResult::Value(_) => Err("Unexpected result".into()),
        }
    }

    pub async fn get(&mut self, key: &str) -> Result<String, Box<dyn Error + Send + Sync>> {
        let req = serialize(&KVCommand::Get { key: key.to_string() })?;
        let _ = self.stub.invoke(req);
        let (_, result) = self.try_recv().await?;
        match deserialize(&result)? {
            KVResult::Value(v) => Ok(v),
            KVResult::Err(e) => Err(e.into()),
            KVResult::Ok => Err("Unexpected result".into()),
        }
    }

    pub async fn del(&mut self, key: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
        let req = serialize(&KVCommand::Del { key: key.to_string() })?;
        let _ = self.stub.invoke(req);
        let (_, result) = self.try_recv().await?;
        match deserialize(&result)? {
            KVResult::Ok => Ok(()),
            KVResult::Err(e) => Err(e.into()),
            KVResult::Value(_) => Err("Unexpected result".into()),
        }
    }
}
