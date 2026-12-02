use std::{error::Error, sync::Arc, time::Duration};

use modsmart::{
    client::{Client, config::ClientConfig},
    common::Sequence,
    state::CommandResult,
};

use network::p2p::{
    auth_impl::StandardAuth,
    tcp::{TcpPeer, TcpSender},
};
use serde_wrapper::{deserialize, serialize};
use tokio::time::timeout;

use crate::{
    config::SetupParams,
    model::{KVCommand, KVResult},
};

const RECV_TIMEOUT: Duration = Duration::from_secs(3);

pub struct KVClient {
    stub: Client<TcpSender<StandardAuth>>,
}

impl KVClient {
    #[must_use]
    pub fn new(params: SetupParams, id: usize) -> Self {
        assert!(id < params.trusted_clients.len());

        let auth = StandardAuth::new(
            params.private_key.clone(),
            *params.trusted_clients.public_key_by_id(id).unwrap(),
            vec![params.trusted_replicas.clone()],
        );
        let bind_addr = params.trusted_clients.addr_by_id(id).unwrap();
        let peer = TcpPeer::new(bind_addr, Arc::new(auth)).expect("Failed to create peer");

        let client_config = ClientConfig::builder()
            .id(id)
            .private_key(params.private_key)
            .trusted_replicas(params.trusted_replicas)
            .build()
            .expect("Failed to create client config");

        Self { stub: Client::new(peer.into(), client_config) }
    }

    async fn try_send_and_receive(
        &mut self, command: KVCommand,
    ) -> Result<(Sequence, CommandResult), Box<dyn Error + Send + Sync>> {
        self.stub.invoke(serialize(&command)?)?;
        match timeout(RECV_TIMEOUT, self.stub.recv_result()).await {
            Ok(Some(v)) => Ok(v),
            Ok(None) => Err("Closed".into()),
            Err(_) => Err("Request timed out".into()),
        }
    }

    pub async fn put(
        &mut self, key: &str, value: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let command = KVCommand::Put { key: key.to_string(), value: value.to_string() };
        let (_, result) = self.try_send_and_receive(command).await?;
        match deserialize(&result)? {
            KVResult::Ok => Ok(()),
            KVResult::Err(e) => Err(e.into()),
            KVResult::Value(_) => Err("Unexpected result".into()),
        }
    }

    pub async fn get(&mut self, key: &str) -> Result<String, Box<dyn Error + Send + Sync>> {
        let command = KVCommand::Get { key: key.to_string() };
        let (_, result) = self.try_send_and_receive(command).await?;
        match deserialize(&result)? {
            KVResult::Value(v) => Ok(v),
            KVResult::Err(e) => Err(e.into()),
            KVResult::Ok => Err("Unexpected result".into()),
        }
    }

    pub async fn del(&mut self, key: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
        let command = KVCommand::Del { key: key.to_string() };
        let (_, result) = self.try_send_and_receive(command).await?;
        match deserialize(&result)? {
            KVResult::Ok => Ok(()),
            KVResult::Err(e) => Err(e.into()),
            KVResult::Value(_) => Err("Unexpected result".into()),
        }
    }
}
