pub mod config;

mod aggregator;

use std::{error::Error, sync::Arc};

use bytes::Bytes;
use network::{
    crypto::{
        auth::Authenticator,
        signing::{PublicKey, Signed},
    },
    peer::{PeerReceiver, PeerSender},
};
use serialization::{deserialize, serialize};
use tokio::sync::mpsc;

use crate::{
    client::{aggregator::Aggregator, config::ClientConfig},
    common::{Sequence, derive_f},
    request::{Reply, Request},
    state::{Command, CommandResult},
};

/// Models a client as described in the Mod-SMaRt paper. Can be used to send a command to all known
/// replicas via [`Client<S>::invoke`]. Results can be received via [`Client<S>::recv_result`].
pub struct Client<A: Authenticator, S: PeerSender> {
    id: PublicKey,
    next_sequence: Sequence,
    sender: S,
    config: ClientConfig<A>,
    aggregator: Arc<Aggregator>,
    rx_reply: mpsc::UnboundedReceiver<(Sequence, CommandResult)>,
}

impl<A: Authenticator, S: PeerSender> Client<A, S> {
    /// Creates a new [`Client`].
    ///
    /// For the system to work correctly, all clients must be provided with an identical set of
    /// trusted replicas via [`ClientConfig`], which must also carry a valid private key belonging
    /// to the same pair as this client's public key from the trusted client set passed to all
    /// replicas.
    pub fn new(peer: (S, impl PeerReceiver + Send + 'static), config: ClientConfig<A>) -> Self {
        let reply_threshold = reply_threshold(config.auth.replicas().addresses().len());
        let (sender, receiver) = peer;
        let (tx_reply, rx_reply) = mpsc::unbounded_channel();
        let aggregator = Arc::new(Aggregator::new(reply_threshold, tx_reply));

        let aggregator_ = aggregator.clone();
        tokio::spawn(async move {
            Self::listen(receiver, aggregator_).await;
        });

        let id = config.auth.private_key().public_key();

        Client { id, next_sequence: 0, sender, config, aggregator, rx_reply }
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
        let request = Request::new(self.id, self.next_sequence, cmd);
        let request = Signed::<Request>::with_signer(request, self.config.auth.private_key())?;
        let replicas = self.config.auth.replicas();

        log::info!("Broadcasting to {} replicas", replicas.len());
        self.sender.broadcast(replicas.addresses(), Bytes::from(serialize(&request)?));
        self.aggregator.track(self.next_sequence);
        Ok(())
    }

    /// Listens for replies from the set of trusted replicas and lets [`Aggregator`] process and
    /// potentially count them towards the reply quorum of the request that shares their sequence
    /// number.
    async fn listen(mut receiver: impl PeerReceiver, aggregator: Arc<Aggregator>) {
        while let Some(msg) = receiver.recv().await {
            match deserialize::<Reply>(&msg.data) {
                Ok(reply) => aggregator.process(reply),
                Err(e) => log::warn!("Invalid reply: {e}"),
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
    use bytes::Bytes;
    use network::{
        crypto::{
            auth::Authenticator,
            keygen::{derive_private_public_keys, generate_key_pair},
        },
        peer::*,
        trust::Trusted,
    };
    use serialization::serialize;
    use tokio::{sync::mpsc, time::timeout};

    use std::{sync::Arc, time::Duration};

    use crate::{
        client::{Client, config::ClientConfig},
        common::Sequence,
        request::Reply,
        tests::common::{MockAuthenticator, MockReceiver, MockSender},
    };

    const RECV_TIMEOUT: Duration = Duration::from_millis(250);
    const REPLICA_COUNT: usize = 4;
    const TEST_RESULT: &str = "test";

    #[tokio::test]
    async fn receive_f_plus_1_replies_from_different_replicas() {
        const SEQ: Sequence = 1;
        let (mut client, tx) = fixture(REPLICA_COUNT);
        for (id, addr) in client.config.auth.replicas().addresses().iter().enumerate() {
            let reply = Reply::new(id, SEQ, TEST_RESULT.as_bytes().to_vec());
            let reply = Bytes::from(serialize(&reply).unwrap());
            tx.send(Message::new(reply, *addr)).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        let (_, result) = timeout(RECV_TIMEOUT, client.recv_result()).await.unwrap().unwrap();
        assert_eq!(result, TEST_RESULT.as_bytes().to_vec());
    }

    #[tokio::test]
    async fn discard_late_replies_for_already_resolved_requests() {
        const SEQ: Sequence = 1;
        let (mut client, tx) = fixture(REPLICA_COUNT);
        // r0 and r1 send their replies
        for (id, addr) in client.config.auth.replicas().addresses().iter().take(2).enumerate() {
            let reply = Reply::new(id, SEQ, TEST_RESULT.as_bytes().to_vec());
            let reply = Bytes::from(serialize(&reply).unwrap());
            tx.send(Message::new(reply, *addr)).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        let _ = timeout(RECV_TIMEOUT, client.recv_result()).await.unwrap().unwrap();

        // r2 and r3 send their replies too late
        for (id, addr) in client.config.auth.replicas().addresses().iter().skip(2).enumerate() {
            let reply = Reply::new(id, SEQ, TEST_RESULT.as_bytes().to_vec());
            let reply = Bytes::from(serialize(&reply).unwrap());
            tx.send(Message::new(reply, *addr)).await.unwrap();
        }
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_with_unexpected_sequence() {
        const WRONG_SEQUENCE: Sequence = 10;
        let (mut client, tx) = fixture(REPLICA_COUNT);
        for (id, addr) in client.config.auth.replicas().addresses().iter().enumerate() {
            let reply = Reply::new(id, WRONG_SEQUENCE, TEST_RESULT.as_bytes().to_vec());
            let reply = Bytes::from(serialize(&reply).unwrap());
            tx.send(Message::new(reply, *addr)).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    #[tokio::test]
    async fn discard_duplicate_replies() {
        const SEQ: Sequence = 1;
        let (mut client, tx) = fixture(REPLICA_COUNT);
        let reply = Reply::new(0, SEQ, TEST_RESULT.as_bytes().to_vec());
        let reply = Bytes::from(serialize(&reply).unwrap());
        let source = client.config.auth.replicas().addr_by_id(0).unwrap();

        for _ in 0..REPLICA_COUNT {
            tx.send(Message::new(reply.clone(), source)).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_if_they_cannot_be_deserialized() {
        let (mut client, tx) = fixture(REPLICA_COUNT);
        let wrong_format = Bytes::from(TEST_RESULT.as_bytes().to_vec());
        for addr in client.config.auth.replicas().addresses() {
            tx.send(Message::new(wrong_format.clone(), *addr)).await.unwrap();
        }
        client.invoke(Vec::new()).unwrap();
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    #[tokio::test]
    async fn do_not_return_any_results_if_no_replies_have_been_received() {
        let (mut client, _) = fixture(REPLICA_COUNT);
        client.invoke(Vec::new()).unwrap();
        assert!(timeout(RECV_TIMEOUT, client.recv_result()).await.is_err());
    }

    fn fixture(
        replica_count: usize,
    ) -> (Client<MockAuthenticator, MockSender>, mpsc::Sender<Message>) {
        let _ = env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

        let (mut sender, mut receiver) = (MockSender::new(), MockReceiver::new());
        sender.expect_send().returning(|_, _| tokio::spawn(async { Ok(()) }));
        sender.expect_broadcast().returning(|_, _| vec![]);
        let tx = receiver.configure_mock_recv(32);

        let (client_privkey, _) = derive_private_public_keys(&generate_key_pair());
        let replica_pairs: Vec<_> = (0..replica_count).map(|_| generate_key_pair()).collect();
        let replica_keys: Vec<_> = replica_pairs.iter().map(derive_private_public_keys).collect();
        // Supply fake addresses so that the client knows how many replies it has to wait for
        let replicas_info: Vec<_> = (0..replica_count)
            .map(|i| (format!("127.0.0.1:{}", 5000 + i).parse().unwrap(), replica_keys[i].1))
            .collect();

        let mut auth = MockAuthenticator::new();
        auth.expect_private_key().return_const(client_privkey);
        auth.expect_replicas().return_const(Trusted::new(replicas_info));

        let config = ClientConfig::builder().authenticator(Arc::new(auth)).build().unwrap();
        let client = Client::new((sender, receiver), config);
        (client, tx)
    }
}
