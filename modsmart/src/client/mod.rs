pub mod config;

mod aggregator;

use std::{error::Error, sync::Arc};

use bytes::Bytes;
use network::{
    crypto::signing::{Signed, Verifier},
    p2p::peer::{PeerReceiver, PeerSender},
    trust::Trusted,
};
use serde_wrapper::{deserialize, serialize};
use tokio::sync::mpsc;

use crate::{
    client::{aggregator::Aggregator, config::ClientConfig},
    common::{Sequence, derive_f},
    request::{Reply, Request},
    state::{Command, CommandResult},
};

/// Models a client as described in the Mod-SMaRt paper. Can be used to send a command to all known
/// replicas via [`Client<S>::invoke`]. Results can be received via [`Client<S>::recv_result`].
pub struct Client<S: PeerSender> {
    replicas: Arc<Trusted>,
    next_sequence: Sequence,
    sender: S,
    config: ClientConfig,
    aggregator: Arc<Aggregator>,
    rx_reply: mpsc::UnboundedReceiver<(Sequence, CommandResult)>,
}

impl<S: PeerSender> Client<S> {
    /// Creates a new [`Client`].
    ///
    /// For the system to work correctly, all clients need to be provided with an identical set of
    /// trusted replicas, and the given [`ClientConfig`] needs to carry a valid private key (which
    /// must belong to the same pair as the public key associated with this client in the client
    /// trusted set that's passed to all replicas).
    ///
    /// If [`QuicPeer`] is used as the implementation of [`PeerSender`], its private key and
    /// certificates must correspond to, respectively, this client's private key and the
    /// certificates of all trusted replicas and clients.
    pub fn new(
        replicas: Trusted, peer: (S, impl PeerReceiver + Send + 'static), config: ClientConfig,
    ) -> Self {
        let reply_threshold = reply_threshold(replicas.addresses().len());
        let (sender, receiver) = peer;
        let (tx_reply, rx_reply) = mpsc::unbounded_channel();
        let aggregator = Arc::new(Aggregator::new(reply_threshold, tx_reply));
        let replicas = Arc::new(replicas);

        let aggregator_ = aggregator.clone();
        let replicas_ = replicas.clone();
        tokio::spawn(async move {
            Self::listen(receiver, replicas_, aggregator_).await;
        });

        Client { replicas, next_sequence: 0, sender, config, aggregator, rx_reply }
    }

    /// Sends the given serialized command to all trusted replicas. A background task will gather
    /// `f + 1` identical replies (where `f` is derived from the set of trusted replicas `R` as
    /// `(|R| - 1) / 3`).
    ///
    /// # Errors
    ///
    /// Returns an error if the request cannot be signed or serialized.
    pub fn invoke(&mut self, cmd: Command) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.next_sequence += 1;
        let request = Request::new(self.config.id, self.next_sequence, cmd);
        let request = Signed::<Request>::from_signer(request, &self.config.private_key)?;
        log::info!("Broadcasting to {} replicas", self.replicas.addresses().len());
        self.sender.broadcast(self.replicas.addresses(), Bytes::from(serialize(&request)?));
        self.aggregator.track(self.next_sequence);
        Ok(())
    }

    /// Listens for replies from the set of trusted replicas and, if their signature is valid, lets
    /// [`Aggregator`] process and potentially count them towards the reply quorum of the request
    /// that shares their sequence number.
    async fn listen(
        mut receiver: impl PeerReceiver, replicas: Arc<Trusted>, aggregator: Arc<Aggregator>,
    ) {
        while let Some(msg) = receiver.rx().recv().await {
            if let Ok(reply) = deserialize::<Signed<Reply>>(&msg.data) {
                let (reply, signature) = reply.into();
                let (replica_id, sequence) = *reply.id();
                let Some(replica_key) = replicas.public_key(replica_id) else {
                    log::debug!(
                        "Discarded reply from unknown replica r{replica_id} (seq {sequence})"
                    );
                    continue;
                };
                if replica_key.verify(&reply, &signature).is_err() {
                    log::debug!("Invalid reply signature from r{replica_id} (seq {sequence})");
                    continue;
                }
                aggregator.process(reply);
            }
        }
    }

    /// Waits indefinitely for results to previously-sent requests. Returns `None` if the receiving
    /// channel has been closed.
    pub async fn recv_result(&mut self) -> Option<(Sequence, CommandResult)> {
        self.rx_reply.recv().await
    }
}

fn reply_threshold(n: usize) -> usize {
    derive_f(n) + 1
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
    use tokio::{sync::mpsc, time::timeout};

    use std::time::Duration;

    use crate::{
        client::{Client, config::ClientConfigBuilder},
        common::{NodeAddr, Sequence},
        request::Reply,
        tests::common::{HOSTNAME, MockReceiver, MockSender},
    };

    const RECV_TIMEOUT: Duration = Duration::from_millis(250);
    const REPLICA_COUNT: usize = 4;
    const TEST_RESULT: &str = "test";

    #[tokio::test]
    async fn receive_f_plus_1_replies_from_different_replicas() {
        const SEQ: Sequence = 1;
        let (mut client, tx, replica_keys) = fixture(REPLICA_COUNT);
        for (id, cert) in client.replicas.certs().iter().enumerate() {
            let reply = Reply::new(id, SEQ, TEST_RESULT.as_bytes().to_vec());
            let signature = replica_keys[id].sign(&reply).unwrap();
            let signed = serialize(&Signed::new(reply, signature)).unwrap();
            tx.send(Message::new(signed, cert.clone())).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        let (_, result) = timeout(RECV_TIMEOUT, client.recv_result()).await.unwrap().unwrap();
        assert_eq!(result, TEST_RESULT.as_bytes().to_vec());
    }

    #[tokio::test]
    async fn discard_late_replies_for_already_resolved_requests() {
        const SEQ: Sequence = 1;
        let (mut client, tx, replica_keys) = fixture(REPLICA_COUNT);
        // r0 and r1 send their replies
        for (id, cert) in client.replicas.certs().iter().take(2).enumerate() {
            let reply = Reply::new(id, SEQ, TEST_RESULT.as_bytes().to_vec());
            let signed = Signed::from_signer(reply, &replica_keys[id]).unwrap();
            tx.send(Message::new(serialize(&signed).unwrap(), cert.clone())).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        let _ = timeout(RECV_TIMEOUT, client.recv_result()).await.unwrap().unwrap();

        // r2 and r3 send their replies too late
        for (id, cert) in client.replicas.certs().iter().skip(2).enumerate() {
            let reply = Reply::new(id, SEQ, TEST_RESULT.as_bytes().to_vec());
            let signed = Signed::from_signer(reply, &replica_keys[id]).unwrap();
            tx.send(Message::new(serialize(&signed).unwrap(), cert.clone())).await.unwrap();
        }
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_with_invalid_signatures() {
        const SEQ: Sequence = 1;
        let (mut client, tx, replica_keys) = fixture(REPLICA_COUNT);
        // Sign all replies with the same key
        let key = &replica_keys[0];
        for (id, cert) in client.replicas.certs().iter().enumerate() {
            let reply = Reply::new(id, SEQ, TEST_RESULT.as_bytes().to_vec());
            let signed = Signed::from_signer(reply, key).unwrap();
            tx.send(Message::new(serialize(&signed).unwrap(), cert.clone())).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_with_unexpected_sequence() {
        const WRONG_SEQUENCE: Sequence = 10;
        let (mut client, tx, replica_keys) = fixture(REPLICA_COUNT);
        for (id, cert) in client.replicas.certs().iter().enumerate() {
            let reply = Reply::new(id, WRONG_SEQUENCE, TEST_RESULT.as_bytes().to_vec());
            let signed = Signed::from_signer(reply, &replica_keys[id]).unwrap();
            tx.send(Message::new(serialize(&signed).unwrap(), cert.clone())).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    #[tokio::test]
    async fn discard_duplicate_replies() {
        const SEQ: Sequence = 1;
        let (mut client, tx, replica_keys) = fixture(REPLICA_COUNT);
        let reply = Reply::new(0, SEQ, TEST_RESULT.as_bytes().to_vec());
        let signed = serialize(&Signed::from_signer(reply, &replica_keys[0]).unwrap()).unwrap();
        let source = client.replicas.cert(0).unwrap();

        for _ in 0..REPLICA_COUNT {
            tx.send(Message::new(signed.clone(), source.clone())).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_if_they_cannot_be_deserialized() {
        let (mut client, tx, _) = fixture(REPLICA_COUNT);
        let wrong_format = TEST_RESULT.as_bytes().to_vec();
        for cert in client.replicas.certs() {
            tx.send(Message::new(wrong_format.clone(), cert.clone())).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    #[tokio::test]
    async fn timeout_if_no_replies_received() {
        let (mut client, _, _) = fixture(REPLICA_COUNT);
        client.invoke(Vec::new()).unwrap();
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    fn fixture(
        replica_count: usize,
    ) -> (Client<MockSender>, mpsc::Sender<Message>, Vec<PrivateKey>) {
        let _ = env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

        let (mut sender, mut receiver) = (MockSender::new(), MockReceiver::new());
        sender.expect_address().returning(|| "127.0.0.1:6000".parse().unwrap());
        sender.expect_send().returning(|_, _| tokio::spawn(async { Ok(()) }));
        sender.expect_broadcast().returning(|_, _| vec![]);
        let (tx, rx) = mpsc::channel(32);
        receiver.expect_rx().return_var(rx);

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
        let config = ClientConfigBuilder::new().id(0).private_key(client_privkey).build().unwrap();
        let client = Client::new(Trusted::new(replicas_info), (sender, receiver), config);
        (client, tx, replica_keys.into_iter().map(|p| p.0).collect())
    }
}
