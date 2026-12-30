pub mod config;

mod aggregator;

use std::{error::Error, sync::Arc, time::Duration};

use bytes::Bytes;
use network::{
    keyring::Keyring,
    peer::{PeerReceiver, PeerSender},
};
use serialization::{deserialize, serialize};
use tokio::{
    sync::oneshot::{self},
    task::JoinHandle,
};

use crate::{
    client::{aggregator::Aggregator, config::ClientConfig},
    common::{Sequence, derive_f},
    request::{Reply, Request},
    state::{Command, CommandResult},
};

/// Helper type for a future that will either contain the result of the invoked command or panic
/// if the request times out.
struct PendingRequest {
    seq: Sequence,
    aggregator: Arc<Aggregator>,
    timeout: Duration,
    rx: oneshot::Receiver<CommandResult>,
}

/// Models a client as described in the Mod-SMaRt paper. Can be used to send a command to all known
/// replicas via `Client::invoke`. Requests will time out if replies take too long to arrive
/// (defined via `ClientConfigBuilder::timeout`).
pub struct Client<K: Keyring, S: PeerSender> {
    next_sequence: Sequence,
    sender: S,
    cfg: ClientConfig<K>,
    aggregator: Arc<Aggregator>,
}

impl<K: Keyring, S: PeerSender> Client<K, S> {
    /// Creates a new [`Client`].
    ///
    /// For the system to work correctly, all clients must be provided with [`Keyring`]
    /// instances (via [`ClientConfig`]) containing identical sets of trusted replicas and a valid
    /// private key corresponding to this client's public key from the trusted client set passed to
    /// all replicas.
    pub fn new(peer: (S, impl PeerReceiver + Send + 'static), cfg: ClientConfig<K>) -> Self {
        let reply_threshold = reply_threshold(cfg.ring.replicas().len());
        let (sender, receiver) = peer;
        let aggregator = Arc::new(Aggregator::new(reply_threshold));

        let aggregator_ = aggregator.clone();
        tokio::spawn(async move {
            Self::listen(receiver, aggregator_).await;
        });

        Client { next_sequence: 1, sender, cfg, aggregator }
    }

    /// Sends the given serialized command to all trusted replicas. Returns a [`JoinHandle`] that
    /// will either contain the result of the invoked command if this client receives `f + 1`
    /// identical replies (where `f = (n - 1) / 3`) or panic if the request times out.
    ///
    /// # Errors
    ///
    /// Will return an error if the request cannot be signed or serialized.
    pub fn invoke(
        &mut self, cmd: Command,
    ) -> Result<JoinHandle<CommandResult>, Box<dyn Error + Send + Sync>> {
        let request = Request::new(*self.cfg.ring.public_key(), self.next_sequence, cmd);
        let request = serialize(&self.cfg.ring.private_key().signed(request)?)?;
        let replicas = self.cfg.ring.replicas();
        let rx = self.aggregator.track(self.next_sequence);
        let future = PendingRequest::new(rx, self);

        log::debug!("Broadcasting to {} replicas (seq {})", replicas.len(), self.next_sequence);
        self.sender.broadcast(replicas.addresses(), Bytes::from(request));
        self.next_sequence += 1;
        Ok(tokio::spawn(future.start()))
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
}

fn reply_threshold(n: usize) -> usize {
    derive_f(n) + 1
}

impl PendingRequest {
    fn new(
        rx: oneshot::Receiver<CommandResult>, client: &Client<impl Keyring, impl PeerSender>,
    ) -> Self {
        let aggregator = client.aggregator.clone();
        Self { seq: client.next_sequence, aggregator, timeout: client.cfg.timeout, rx }
    }

    async fn start(mut self) -> CommandResult {
        match tokio::time::timeout(self.timeout, &mut self.rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => panic!("{e}"),
            Err(e) => panic!("Not enough replies for seq {} ({e})", self.seq),
        }
    }
}

impl Drop for PendingRequest {
    fn drop(&mut self) {
        self.aggregator.cancel(self.seq);
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use network::{
        crypto::keygen::{derive_private_public_keys, generate_key_pair},
        keyring::Keyring,
        peer::*,
        trust::Trusted,
    };
    use serialization::serialize;
    use tokio::sync::mpsc;

    use std::{sync::Arc, time::Duration};

    use crate::{
        client::{Client, config::ClientConfig},
        common::Sequence,
        request::Reply,
        tests::common::{MockKeyring, MockReceiver, MockSender},
    };

    const RECV_TIMEOUT: Duration = Duration::from_millis(250);
    const REPLICA_COUNT: usize = 4;
    const TEST_RESULT: &str = "test";

    #[tokio::test]
    async fn receive_f_plus_1_replies_from_different_replicas() {
        const SEQ: Sequence = 1;
        let (mut client, tx) = fixture(REPLICA_COUNT);
        for (id, addr) in client.cfg.ring.replicas().addresses().iter().enumerate() {
            let reply = Reply::new(id, SEQ, TEST_RESULT.as_bytes().to_vec());
            let reply = Bytes::from(serialize(&reply).unwrap());
            tx.send(Message::new(reply, *addr)).await.unwrap();
        }
        let future = client.invoke(Vec::new()).unwrap();
        assert_eq!(future.await.unwrap(), TEST_RESULT.as_bytes().to_vec());
    }

    #[tokio::test]
    async fn discard_replies_with_unexpected_sequence() {
        const WRONG_SEQUENCE: Sequence = 10;
        let (mut client, tx) = fixture(REPLICA_COUNT);
        for (id, addr) in client.cfg.ring.replicas().addresses().iter().enumerate() {
            let reply = Reply::new(id, WRONG_SEQUENCE, TEST_RESULT.as_bytes().to_vec());
            let reply = Bytes::from(serialize(&reply).unwrap());
            tx.send(Message::new(reply, *addr)).await.unwrap();
        }
        let future = client.invoke(Vec::new()).unwrap();
        assert!(future.await.is_err());
    }

    #[tokio::test]
    async fn discard_duplicate_replies() {
        const SEQ: Sequence = 1;
        let (mut client, tx) = fixture(REPLICA_COUNT);
        let reply = Reply::new(0, SEQ, TEST_RESULT.as_bytes().to_vec());
        let reply = Bytes::from(serialize(&reply).unwrap());
        let source = client.cfg.ring.replicas().addr_by_id(0).unwrap();

        for _ in 0..REPLICA_COUNT {
            tx.send(Message::new(reply.clone(), source)).await.unwrap();
        }
        let future = client.invoke(Vec::new()).unwrap();
        assert!(future.await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_if_they_cannot_be_deserialized() {
        let (mut client, tx) = fixture(REPLICA_COUNT);
        let wrong_format = Bytes::from(TEST_RESULT.as_bytes().to_vec());
        for addr in client.cfg.ring.replicas().addresses() {
            tx.send(Message::new(wrong_format.clone(), *addr)).await.unwrap();
        }
        let future = client.invoke(Vec::new()).unwrap();
        assert!(future.await.is_err());
    }

    #[tokio::test]
    async fn time_out_if_no_replies_have_been_received() {
        let (mut client, _) = fixture(REPLICA_COUNT);
        let future = client.invoke(Vec::new()).unwrap();
        assert!(future.await.is_err());
    }

    fn fixture(replica_count: usize) -> (Client<MockKeyring, MockSender>, mpsc::Sender<Message>) {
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

        let mut ring = MockKeyring::new();
        ring.expect_public_key().return_const(client_privkey.public_key());
        ring.expect_private_key().return_const(client_privkey);
        ring.expect_replicas().return_const(Trusted::new(replicas_info));

        let config =
            ClientConfig::builder().keyring(Arc::new(ring)).timeout(RECV_TIMEOUT).build().unwrap();
        let client = Client::new((sender, receiver), config);
        (client, tx)
    }
}
