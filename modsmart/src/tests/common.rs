use std::{net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use mockall::mock;
use network::{
    crypto::{
        auth::{AuthError, Authenticator},
        signing::PrivateKey,
    },
    peer::{BroadcastResultHandle, Message, PeerReceiver, PeerSender, SendResultHandle},
    trust::Trusted,
};
use tokio::sync::{Mutex, mpsc};

use crate::replica::{fair::Fair, logs::RequestsById};

mock! {
    pub Sender {}
    impl PeerSender for Sender {
        fn send(&self, to: SocketAddr, data: Bytes) -> SendResultHandle;
        fn broadcast(&self, peers: &[SocketAddr], data: Bytes) -> BroadcastResultHandle;
    }
}
mock! {
    pub Receiver {}
    impl PeerReceiver for Receiver {
        fn recv(&mut self) -> impl Future<Output = Option<Message>> + Send;
    }
}

mock! {
    pub Authenticator {}
    impl Authenticator for Authenticator {
        fn is_trusted(&self, addr: SocketAddr) -> bool;
        fn sign_message(&self, data: Bytes) -> Result<Bytes, AuthError>;
        fn verify_message(&self, data: Bytes) -> Result<(Bytes, SocketAddr), AuthError>;
        fn clients(&self) -> &Trusted;
        fn replicas(&self) -> &Trusted;
        fn private_key(&self) -> &PrivateKey;
    }
}

impl MockReceiver {
    pub(crate) fn configure_mock_recv(&mut self, buffer: usize) -> mpsc::Sender<Message> {
        let (tx, rx) = mpsc::channel(buffer);
        let rx = Arc::new(Mutex::new(rx));
        self.expect_recv().returning(move || {
            let rx = rx.clone();
            Box::pin(async move { rx.lock().await.recv().await })
        });
        tx
    }
}

pub(crate) struct MockFair {
    pub(crate) max_per_batch: usize,
}

impl Fair for MockFair {
    fn select_batch(&mut self, requests: &RequestsById) -> Vec<crate::request::RequestId> {
        requests.keys().take(self.max_per_batch).copied().collect()
    }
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
