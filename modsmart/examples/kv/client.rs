use std::{error::Error, sync::Arc};

use modsmart::client::{Client, config::ClientConfig};

use network::{
    crypto::auth::standard_auth::StandardAuth,
    peer::{
        config::PeerConfig,
        tcp::{TcpPeer, TcpSender},
    },
    trust::Trusted,
};
use serialization::{deserialize, serialize};

use crate::{
    config::SetupParams,
    model::{KVCommand, KVResult},
};

pub struct KVClient {
    client: Client<StandardAuth, TcpSender>,
}

impl KVClient {
    #[must_use]
    pub fn new(params: &SetupParams) -> Self {
        let auth = StandardAuth::new(
            params.private_key.clone(),
            Trusted::empty(),
            params.trusted_replicas.clone(),
        );
        let auth = Arc::new(auth);
        let public_key = params.private_key.public_key();
        let bind_addr = params.trusted_clients.addr_by_public_key(&public_key).unwrap();

        let peer_config =
            PeerConfig::builder().bind_addr(bind_addr).authenticator(auth.clone()).build().unwrap();
        let peer = TcpPeer::new(&peer_config).unwrap_or_else(|e| panic!("{e}"));

        let client_config =
            ClientConfig::builder().authenticator(auth).build().unwrap_or_else(|e| panic!("{e}"));

        Self { client: Client::new(peer.into(), client_config) }
    }

    pub async fn put(
        &mut self, key: &str, value: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let command =
            serialize(&KVCommand::Put { key: key.to_string(), value: value.to_string() })?;
        let result = self.client.invoke(command)?.await?;
        match deserialize(&result)? {
            KVResult::Ok => Ok(()),
            KVResult::Err(e) => Err(e.into()),
            KVResult::Value(_) => Err("Unexpected result".into()),
        }
    }

    pub async fn get(&mut self, key: &str) -> Result<String, Box<dyn Error + Send + Sync>> {
        let command = serialize(&KVCommand::Get { key: key.to_string() })?;
        let result = self.client.invoke(command)?.await?;
        match deserialize(&result)? {
            KVResult::Value(v) => Ok(v),
            KVResult::Err(e) => Err(e.into()),
            KVResult::Ok => Err("Unexpected result".into()),
        }
    }

    pub async fn del(&mut self, key: &str) -> Result<(), Box<dyn Error + Send + Sync>> {
        let command = serialize(&KVCommand::Del { key: key.to_string() })?;
        let result = self.client.invoke(command)?.await?;
        match deserialize(&result)? {
            KVResult::Ok => Ok(()),
            KVResult::Err(e) => Err(e.into()),
            KVResult::Value(_) => Err("Unexpected result".into()),
        }
    }
}
