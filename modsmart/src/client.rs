use std::{collections::HashSet, io, time::Duration};

use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::{
    p2p::peer::{MessageWithSource, Peer},
    types::{ReplicaId, Reply, Request, Sequence},
};

/// Models a client as described in the Mod-SMaRt paper. Can be used to send a
/// command to all known replicas via [`Client<P>::invoke`].
pub struct Client<P: Peer> {
    replicas: Vec<ReplicaId>,
    next_sequence: Sequence,
    replica_front: (P, mpsc::Receiver<MessageWithSource>),
    recv_timeout: Duration,
}

impl<P: Peer> Client<P> {
    /// Creates a new [`Client<P>`].
    ///
    /// The [`Peer`] instance in `replica_bridge` will be used to communicate
    /// with the replicas.
    /// `recv_timeout` specifies how long this Client should wait for the next
    /// reply from any replica after calling [`Client<P>::invoke`].
    pub fn new(
        replicas: Vec<ReplicaId>, replica_front: (P, mpsc::Receiver<MessageWithSource>),
        recv_timeout: Duration,
    ) -> Self {
        Client { replicas, next_sequence: 0, replica_front, recv_timeout }
    }

    /// Sends the given serialized command to all known replicas and waits for
    /// f + 1 replies (where f is derived from the set of known replicas R as
    /// (|R| - 1) / 3), then returns one of such replies.
    ///
    /// # Errors
    ///
    /// This function will return an error if replicas time out before enough
    /// valid replies are received.
    pub async fn invoke(&mut self, command: Vec<u8>) -> Result<Reply, io::Error> {
        self.next_sequence += 1;
        let request = serde_bare::to_vec(&Request { next_sequence: self.next_sequence, command })?;
        // TODO Retry on error
        let _ = self.replica_front.0.broadcast(request.clone()).await;

        let mut replies = HashSet::<(Reply, ReplicaId)>::new();
        while !self.has_enough_replies(&replies)
            && let Ok(Some(msg)) = timeout(self.recv_timeout, self.replica_front.1.recv()).await
        {
            let Ok(reply) = serde_bare::from_slice::<Reply>(&msg.data).inspect_err(|e| {
                log::error!("Failed to deserialize reply from {} ({e})", msg.source);
            }) else {
                continue;
            };
            let seq_number = reply.sequence;
            let to_insert = (reply, msg.source);
            if seq_number == self.next_sequence && !replies.contains(&to_insert) {
                replies.insert(to_insert);
                log::info!("New reply from {} (seq {})", msg.source, seq_number);
            } else {
                log::warn!("Discarded reply from {} (seq {})", msg.source, seq_number);
            }
        }
        match replies.iter().last() {
            Some((reply, _)) if self.has_enough_replies(&replies) => Ok(reply.clone()),
            _ => Err(io::Error::other(format!(
                "Insufficient number of replies (got {}, but {} were needed)",
                replies.len(),
                self.reply_threshold()
            ))),
        }
    }

    fn has_enough_replies(&self, replies: &HashSet<(Reply, ReplicaId)>) -> bool {
        replies.len() >= self.reply_threshold()
    }

    fn reply_threshold(&self) -> usize {
        let f = (self.replicas.len() - 1) / 3;
        f + 1
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };
    use tokio::sync::{mpsc, oneshot};

    use crate::{
        client::{Client, Reply},
        p2p::peer::*,
        types::ReplicaId,
    };

    const REPLICA_COUNT: usize = 4;
    const TEST_REP: &str = "test";
    const RECV_TIMEOUT: Duration = Duration::from_millis(500);

    #[tokio::test]
    async fn receive_f_plus_1_replies_from_different_replicas() {
        let (mut client, replicas, tx) = fixture(REPLICA_COUNT);
        let rep = serde_bare::to_vec(&Reply { sequence: 1, result: TEST_REP.as_bytes().to_vec() })
            .unwrap();
        for source in replicas {
            tx.send(MessageWithSource { data: rep.clone(), source }).await.unwrap();
        }
        let res = client.invoke(Vec::new()).await.unwrap();
        assert_eq!(res.sequence, 1);
        assert_eq!(res.result, TEST_REP.as_bytes().to_vec());
    }

    #[tokio::test]
    async fn discard_already_received_replies() {
        let (mut client, replicas, tx) = fixture(REPLICA_COUNT);
        let rep = serde_bare::to_vec(&Reply { sequence: 1, result: TEST_REP.as_bytes().to_vec() })
            .unwrap();
        let source = replicas[0];
        for _ in 0..REPLICA_COUNT {
            tx.send(MessageWithSource { data: rep.clone(), source }).await.unwrap();
        }
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn discard_replies_that_cannot_be_deserialized() {
        let (mut client, replicas, tx) = fixture(REPLICA_COUNT);
        let wrong_format = TEST_REP.as_bytes().to_vec();
        for source in replicas {
            tx.send(MessageWithSource { data: wrong_format.clone(), source }).await.unwrap();
        }
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    #[tokio::test]
    async fn timeout_if_no_replies_received() {
        let (mut client, _, _) = fixture(REPLICA_COUNT);
        assert!(client.invoke(Vec::new()).await.is_err());
    }

    fn fixture(
        replica_count: usize,
    ) -> (Client<MockPeer>, Vec<ReplicaId>, mpsc::Sender<MessageWithSource>) {
        let _ = env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();

        let mut replica_front = MockPeer::new();
        replica_front.expect_send().returning(|_, _| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        replica_front.expect_broadcast().returning(|_| {
            let (_, rx) = oneshot::channel();
            Ok(rx)
        });
        // Supply fake addresses so that the client knows how many replies it has to wait for
        let replica_ids: Vec<ReplicaId> = (0..replica_count)
            .map(|i| ReplicaId::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5000 + i as u16))
            .collect();
        let (tx, rx) = mpsc::channel(32);
        let client = Client::new(replica_ids.clone(), (replica_front, rx), RECV_TIMEOUT);
        (client, replica_ids, tx)
    }
}
