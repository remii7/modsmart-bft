use std::{collections::HashSet, error::Error, fmt::Display, time::Duration};

use network::{
    crypto::pk::{PrivateKey, Signed, Signer},
    p2p::peer::Peer,
    trust::Trusted,
};
use serde_wrapper::{deserialize, serialize};
use tokio::time::timeout;

use crate::{
    common::derive_f,
    request::{Reply, Request},
    types::{ReplicaAddr, Sequence},
};

pub struct ClientConfig {
    private_key: PrivateKey,
    recv_timeout: Duration,
}

/// Models a client as described in the Mod-SMaRt paper. Can be used to send a
/// command to all known replicas via [`Client<P>::invoke`].
pub struct Client<TPeer: Peer> {
    replicas: Trusted,
    next_sequence: Sequence,
    replica_comm: TPeer,
    config: ClientConfig,
}

impl<P: Peer> Client<P> {
    /// Creates a new [`Client<P>`].
    ///
    /// `replica_comm` will be used to communicate with the set of trusted replicas.
    /// `config` needs to be built via a `ClientConfigBuilder` instance.
    pub fn new(replicas: Trusted, replica_comm: P, config: ClientConfig) -> Self {
        Client { replicas, next_sequence: 0, replica_comm, config }
    }

    /// Sends the given serialized command to all trusted replicas and waits for `f + 1` replies
    /// (where `f` is derived from the set of trusted replicas `R` as `(|R| - 1) / 3`), then returns
    /// one of such replies.
    ///
    /// # Errors
    ///
    /// This function will return an error if the request cannot be signed or if replicas time out
    /// before enough valid replies are received.
    pub async fn invoke(&mut self, cmd: Vec<u8>) -> Result<Reply, Box<dyn Error + Send + Sync>> {
        self.next_sequence += 1;
        let client_addr = self.replica_comm.address();
        let request = Request::new(client_addr, self.next_sequence, cmd);
        let proof = self.config.private_key.sign(&request)?;
        let request = serialize(&Signed::<Request>::new(request, proof))?;
        // TODO Retry on error
        log::info!("Broadcasting to {} replicas", self.replicas.contacts().len());
        self.replica_comm.broadcast(self.replicas.contacts(), &request);

        let mut replies = HashSet::<(Reply, ReplicaAddr)>::new();
        while !self.has_enough_replies(&replies)
            && let Ok(Some(msg)) =
                timeout(self.config.recv_timeout, self.replica_comm.rx().recv()).await
        {
            let Ok(reply) = deserialize::<Reply>(&msg.data) else {
                continue;
            };
            let sequence = reply.sequence;
            let to_insert = (reply, msg.source);
            if sequence == self.next_sequence && !replies.contains(&to_insert) {
                replies.insert(to_insert);
                log::info!("New reply from {} (seq {})", msg.source, sequence);
            } else {
                log::warn!("Discarded reply from {} (seq {})", msg.source, sequence);
            }
        }

        match replies.iter().last() {
            Some((reply, _)) if self.has_enough_replies(&replies) => Ok(reply.clone()),
            _ => Err(format!(
                "Insufficient number of replies (got {}, but {} were needed)",
                replies.len(),
                self.reply_threshold()
            )
            .into()),
        }
    }

    fn has_enough_replies(&self, replies: &HashSet<(Reply, ReplicaAddr)>) -> bool {
        replies.len() >= self.reply_threshold()
    }

    fn reply_threshold(&self) -> usize {
        derive_f(self.replicas.contacts().len()) + 1
    }
}

#[derive(Default)]
pub struct ClientConfigBuilder {
    private_key: Option<PrivateKey>,
    recv_timeout: Duration,
}

#[derive(Debug)]
pub enum ClientConfigError {
    PrivateKeyMissing,
}

impl ClientConfigBuilder {
    #[must_use]
    pub fn new() -> Self {
        const RECV_TIMEOUT: Duration = Duration::from_secs(1);
        Self { private_key: None, recv_timeout: RECV_TIMEOUT }
    }

    /// Private key that will be used to sign requests. Trusted replicas need to have access to
    /// the corresponding public key for validation purposes.
    #[must_use]
    pub fn private_key(mut self, key: PrivateKey) -> Self {
        self.private_key = Some(key);
        self
    }

    /// Specifies how long the client should wait for the next reply from any replica when calling
    /// [`Client<P>::invoke`].
    #[must_use]
    pub fn recv_timeout(mut self, recv_timeout: Duration) -> Self {
        self.recv_timeout = recv_timeout;
        self
    }

    /// Consumes this builder and creates a `ClientConfig`.
    ///
    /// # Errors
    ///
    /// This function will return an error if a private key was not supplied beforehand.
    pub fn build(self) -> Result<ClientConfig, ClientConfigError> {
        let Some(private_key) = self.private_key else {
            return Err(ClientConfigError::PrivateKeyMissing);
        };
        Ok(ClientConfig { private_key, recv_timeout: self.recv_timeout })
    }
}

impl Error for ClientConfigError {}
impl Display for ClientConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientConfigError::PrivateKeyMissing => write!(f, "Private key not set"),
        }
    }
}

#[cfg(test)]
mod tests {
    use mockall::mock;
    use network::{
        crypto::{
            keygen::{derive_private_public_keys, generate_key_pair},
            pk::PublicKey,
        },
        p2p::peer::*,
        trust::Trusted,
    };
    use serde_wrapper::serialize;
    use tokio::sync::mpsc;

    use std::net::SocketAddr;

    use crate::{
        client::{Client, ClientConfigBuilder, Reply},
        tests::common::HOSTNAME,
    };

    const REPLICA_COUNT: usize = 4;
    const TEST_REP: &str = "test";

    #[tokio::test]
    async fn receive_f_plus_1_replies_from_different_replicas() {
        let (mut client, tx) = fixture(REPLICA_COUNT);
        let rep = serialize(&Reply { sequence: 1, result: TEST_REP.as_bytes().to_vec() }).unwrap();
        for Contact { address, .. } in client.replicas.contacts() {
            tx.send(Message { data: rep.clone(), source: *address }).await.unwrap();
        }
        let res = client.invoke(Vec::new()).await.unwrap();
        assert_eq!(res.sequence, 1);
        assert_eq!(res.result, TEST_REP.as_bytes().to_vec());
    }

    #[tokio::test]
    async fn discard_duplicate_replies() {
        let (mut client, tx) = fixture(REPLICA_COUNT);
        let rep = serialize(&Reply { sequence: 1, result: TEST_REP.as_bytes().to_vec() }).unwrap();
        let source = client.replicas.contact(0).unwrap().address;
        for _ in 0..REPLICA_COUNT {
            tx.send(Message { data: rep.clone(), source }).await.unwrap();
        }
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_if_they_cannot_be_deserialized() {
        let (mut client, tx) = fixture(REPLICA_COUNT);
        let wrong_format = TEST_REP.as_bytes().to_vec();
        for Contact { address, .. } in client.replicas.contacts() {
            tx.send(Message { data: wrong_format.clone(), source: *address }).await.unwrap();
        }
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn timeout_if_no_replies_received() {
        let (mut client, _) = fixture(REPLICA_COUNT);
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    fn fixture(replica_count: usize) -> (Client<MockPeer>, mpsc::Sender<Message>) {
        let _ = env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

        let mut replica_comm = MockPeer::new();
        replica_comm.expect_address().returning(|| "127.0.0.1:6000".parse().unwrap());
        replica_comm.expect_send().returning(|_, _| tokio::spawn(async { Ok(()) }));
        replica_comm.expect_broadcast().returning(|_, _| vec![]);
        let (tx, rx) = mpsc::channel(32);
        replica_comm.expect_rx().return_var(rx);

        let (private_key, _) = derive_private_public_keys(&generate_key_pair());
        let config = ClientConfigBuilder::new().private_key(private_key).build().unwrap();
        // Supply fake addresses so that the client knows how many replies it has to wait for
        let replicas: Vec<(Contact, PublicKey)> = (0..replica_count)
            .map(|i| {
                (
                    Contact::new(
                        format!("127.0.0.1:{}", 5000 + i).parse().unwrap(),
                        HOSTNAME.to_string(),
                    ),
                    derive_private_public_keys(&generate_key_pair()).1,
                )
            })
            .collect();
        let client = Client::new(Trusted::new(replicas), replica_comm, config);
        (client, tx)
    }

    mock! {
        pub Peer {}
        impl Peer for Peer {
            fn send(&self, to: Contact, data: Vec<u8>) -> SendResultHandle;
            fn broadcast(&self, peers: &[Contact], data: &[u8]) -> BroadcastResultHandle;
            fn address(&self) -> SocketAddr;
            fn rx(&mut self) -> &mut mpsc::Receiver<Message>;
        }
    }
}
