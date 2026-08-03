pub mod config;

use std::{
    collections::{HashMap, HashSet},
    error::Error,
};

use network::{
    crypto::signing::{Signature, Signed, Verifier},
    p2p::peer::Peer,
    trust::Trusted,
};
use serde_wrapper::{deserialize, serialize};
use tokio::time::timeout;

use crate::{
    client::config::ClientConfig,
    common::{Command, CommandResult, NodeId, Sequence, derive_f},
    request::{Reply, Request},
};

/// Models a client as described in the Mod-SMaRt paper. Can be used to send a
/// command to all known replicas via [`Client<P>::invoke`].
pub struct Client<P: Peer> {
    replicas: Trusted,
    next_sequence: Sequence,
    peer: P,
    config: ClientConfig,
}

impl<P: Peer> Client<P> {
    /// Creates a new [`Client<P>`].
    ///
    /// `net` will be used to communicate with the set of trusted replicas.
    /// `config` needs to be built via a `ClientConfigBuilder` instance.
    pub fn new(replicas: Trusted, peer: P, config: ClientConfig) -> Self {
        Client { replicas, next_sequence: 0, peer, config }
    }

    /// Sends the given serialized command to all trusted replicas and waits for `f + 1` replies
    /// (where `f` is derived from the set of trusted replicas `R` as `(|R| - 1) / 3`), then returns
    /// the result of that command's execution.
    ///
    /// # Errors
    ///
    /// This function will return an error if the request cannot be signed or if replicas time out
    /// before enough valid replies are received.
    pub async fn invoke(
        &mut self, cmd: Command,
    ) -> Result<CommandResult, Box<dyn Error + Send + Sync>> {
        self.next_sequence += 1;
        let request = Request::new(self.config.id, self.next_sequence, cmd);
        let request = Signed::<Request>::from_signer(request, &self.config.private_key)?;
        // TODO Retry on error
        log::info!("Broadcasting to {} replicas", self.replicas.addresses().len());
        self.peer.broadcast(self.replicas.addresses(), &serialize(&request)?);
        self.gather_replies(self.next_sequence).await
    }

    /// Gathers f+1 identical replies to the request with the given sequence number.
    ///
    /// Since the current logic is executed serially, there can never be more than one active
    /// request at a time for this client and any replies with an unexpected sequence number must
    /// be for already-resolved requests.
    ///
    /// TODO Concurrent requests
    #[inline]
    async fn gather_replies(
        &mut self, expected: Sequence,
    ) -> Result<CommandResult, Box<dyn Error + Send + Sync>> {
        let mut replicas_by_result: HashMap<CommandResult, HashSet<NodeId>> = HashMap::new();
        let mut final_result: Option<CommandResult> = None;

        while final_result.is_none()
            && let Ok(Some(msg)) = timeout(self.config.recv_timeout, self.peer.rx().recv()).await
        {
            let Ok(signed_reply) = deserialize::<Signed<Reply>>(&msg.data) else {
                continue;
            };
            let (reply, signature): (Reply, Signature) = signed_reply.into();
            let (replica_id, sequence) = *reply.id();
            let Some(replica_key) = self.replicas.public_key(replica_id) else {
                log::warn!("Discarded reply from unknown replica {replica_id} (seq {sequence})");
                continue;
            };
            if replica_key.verify(&reply, &signature).is_err() {
                log::warn!("Invalid reply signature from replica {replica_id} (seq {sequence})");
                continue;
            }
            if sequence != expected {
                log::warn!(
                    "Unexpected seq from replica {replica_id} ({sequence} instead of {expected})",
                );
                continue;
            }
            let result = reply.into_result();
            let replicas = {
                // Only clone the result if an entry does not already exist
                match replicas_by_result.get_mut(&result) {
                    Some(replicas) => replicas,
                    None => replicas_by_result.entry(result.clone()).or_default(),
                }
            };
            if !replicas.insert(replica_id) {
                log::warn!(
                    "Discarded duplicate reply from replica {} (seq {})",
                    replica_id,
                    sequence
                );
                continue;
            }

            log::info!("New reply from replica {} (seq {})", replica_id, sequence);
            if replicas.len() >= self.reply_threshold() {
                final_result = Some(result);
            }
        }

        match final_result {
            Some(result) => Ok(result),
            None => {
                Err(format!("Insufficient number of replies (needed {})", self.reply_threshold())
                    .into())
            }
        }
    }

    fn reply_threshold(&self) -> usize {
        derive_f(self.replicas.addresses().len()) + 1
    }
}

#[cfg(test)]
mod tests {
    use network::{
        crypto::{
            keygen::{derive_private_public_keys, generate_key_pair, self_signed_cert},
            signing::{CertificateDer, PrivateKey, PublicKey, Signed, Signer},
        },
        p2p::peer::*,
        trust::Trusted,
    };
    use serde_wrapper::serialize;
    use tokio::sync::mpsc;

    use std::time::Duration;

    use crate::{
        client::{Client, config::ClientConfigBuilder},
        common::{NodeAddr, Sequence},
        request::Reply,
        tests::common::{HOSTNAME, MockPeer},
    };

    const REPLICA_COUNT: usize = 4;
    const TEST_RESULT: &str = "test";

    #[tokio::test]
    async fn receive_f_plus_1_replies_from_different_replicas() {
        let (mut client, tx, replica_keys) = fixture(REPLICA_COUNT);
        for (id, cert) in client.replicas.certs().iter().enumerate() {
            let reply = Reply::new(id, 1, TEST_RESULT.as_bytes().to_vec());
            let signature = replica_keys[id].sign(&reply).unwrap();
            let signed = serialize(&Signed::new(reply, signature)).unwrap();
            tx.send(Message::new(signed, cert.clone())).await.unwrap();
        }
        let res = client.invoke(Vec::new()).await.unwrap();
        assert_eq!(res, TEST_RESULT.as_bytes().to_vec());
    }

    #[tokio::test]
    async fn discard_replies_with_invalid_signatures() {
        let (mut client, tx, replica_keys) = fixture(REPLICA_COUNT);
        // Sign all replies with the same key
        let key = &replica_keys[0];
        for (id, cert) in client.replicas.certs().iter().enumerate() {
            let reply = Reply::new(id, 1, TEST_RESULT.as_bytes().to_vec());
            let signature = key.sign(&reply).unwrap();
            let signed = serialize(&Signed::new(reply, signature)).unwrap();
            tx.send(Message::new(signed, cert.clone())).await.unwrap();
        }
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_with_unexpected_sequence() {
        const WRONG_SEQUENCE: Sequence = 10;
        let (mut client, tx, replica_keys) = fixture(REPLICA_COUNT);
        for (id, cert) in client.replicas.certs().iter().enumerate() {
            let reply = Reply::new(id, WRONG_SEQUENCE, TEST_RESULT.as_bytes().to_vec());
            let signature = replica_keys[id].sign(&reply).unwrap();
            let signed = serialize(&Signed::new(reply, signature)).unwrap();
            tx.send(Message::new(signed, cert.clone())).await.unwrap();
        }
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn discard_duplicate_replies() {
        let (mut client, tx, replica_keys) = fixture(REPLICA_COUNT);
        let reply = Reply::new(0, 1, TEST_RESULT.as_bytes().to_vec());
        let signature = replica_keys[0].sign(&reply).unwrap();
        let signed = serialize(&Signed::new(reply, signature)).unwrap();
        let source = client.replicas.cert(0).unwrap();

        for _ in 0..REPLICA_COUNT {
            tx.send(Message::new(signed.clone(), source.clone())).await.unwrap();
        }
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_if_they_cannot_be_deserialized() {
        let (mut client, tx, _) = fixture(REPLICA_COUNT);
        let wrong_format = TEST_RESULT.as_bytes().to_vec();
        for cert in client.replicas.certs() {
            tx.send(Message::new(wrong_format.clone(), cert.clone())).await.unwrap();
        }
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn timeout_if_no_replies_received() {
        let (mut client, _, _) = fixture(REPLICA_COUNT);
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    fn fixture(replica_count: usize) -> (Client<MockPeer>, mpsc::Sender<Message>, Vec<PrivateKey>) {
        const RECV_TIMEOUT: Duration = Duration::from_millis(250);
        let _ = env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

        let mut peer = MockPeer::new();
        peer.expect_address().returning(|| "127.0.0.1:6000".parse().unwrap());
        peer.expect_send().returning(|_, _| tokio::spawn(async { Ok(()) }));
        peer.expect_broadcast().returning(|_, _| vec![]);
        let (tx, rx) = mpsc::channel(32);
        peer.expect_rx().return_var(rx);

        let (client_privkey, _) = derive_private_public_keys(&generate_key_pair());
        let replica_pairs: Vec<_> = (0..replica_count).map(|_| generate_key_pair()).collect();
        let replica_keys: Vec<_> = replica_pairs.iter().map(derive_private_public_keys).collect();
        // Supply fake addresses so that the client knows how many replies it has to wait for
        let replicas_info: Vec<(NodeAddr, PublicKey, CertificateDer<'static>)> = (0..replica_count)
            .map(|i| {
                (
                    format!("127.0.0.1:{}", 5000 + i).parse().unwrap(),
                    replica_keys[i].1,
                    self_signed_cert(&replica_pairs[i], HOSTNAME),
                )
            })
            .collect();
        let config = ClientConfigBuilder::new()
            .id(0)
            .private_key(client_privkey)
            .recv_timeout(RECV_TIMEOUT)
            .build()
            .unwrap();
        let client = Client::new(Trusted::new(replicas_info), peer, config);
        (client, tx, replica_keys.into_iter().map(|p| p.0).collect())
    }
}
