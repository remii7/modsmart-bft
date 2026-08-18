use std::{net::SocketAddr, time::Duration};

use bytes::Bytes;
use tokio::sync::mpsc;

use mockall::mock;
use network::{
    crypto::signing::{PrivateKey, Signed, Signer},
    p2p::peer::{BroadcastResultHandle, Message, PeerReceiver, PeerSender, SendResultHandle},
};

use crate::{replica::config::FairnessPredicate, request::Request};

pub(crate) const HOSTNAME: &str = "localhost";

mock! {
    pub Sender {}
    impl PeerSender for Sender {
        fn send(&self, to: SocketAddr, data: Bytes) -> SendResultHandle;
        fn broadcast(&self, peers: &[SocketAddr], data: Bytes) -> BroadcastResultHandle;
        fn address(&self) -> SocketAddr;
    }
}
mock! {
    pub Receiver {}
    impl PeerReceiver for Receiver {
        fn rx(&mut self) -> &mut mpsc::Receiver<Message>;
    }
}

pub(crate) fn mock_fair(max_batch: usize) -> Box<dyn FairnessPredicate> {
    Box::new(move |to_order| to_order.keys().take(max_batch).copied().collect())
}

pub(crate) async fn assert_task_does_not_panic(task: tokio::task::JoinHandle<()>, wait: Duration) {
    tokio::time::sleep(wait).await;
    task.abort();
    match task.await {
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        _ => (),
    }
}

pub(crate) async fn assert_tasks_do_not_panic(mut set: tokio::task::JoinSet<()>, wait: Duration) {
    tokio::time::sleep(wait).await;
    set.abort_all();
    while let Some(res) = set.join_next().await {
        match res {
            Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
            _ => (),
        }
    }
}

pub fn signed_request(
    req: Request, key: &PrivateKey,
) -> Result<Signed<Request>, Box<dyn std::error::Error + Send + Sync>> {
    let signature = key.sign(&req)?;
    Ok(Signed::<Request>::new(req, signature))
}
