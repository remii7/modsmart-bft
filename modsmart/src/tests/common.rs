use std::{error::Error, net::SocketAddr, time::Duration};

use tokio::sync::mpsc;

use mockall::mock;
use network::{
    crypto::pk::{PrivateKey, Signed, Signer, Verifier},
    p2p::peer::{BroadcastResultHandle, Contact, Message, Peer, SendResultHandle},
    trust::Trusted,
};

use crate::{node::config::FairnessPredicate, request::Request, vpconsensus::Decision};

pub(crate) const HOSTNAME: &str = "localhost";

mock! {
    pub Peer {}
    impl Peer for Peer {
        fn send(&self, to: Contact, data: Vec<u8>) -> SendResultHandle;
        fn broadcast(&self, peers: &[Contact], data: &[u8]) -> BroadcastResultHandle;
        fn address(&self) -> SocketAddr;
        fn rx(&mut self) -> &mut mpsc::Receiver<Message>;
    }
}

pub(crate) fn mock_fair(max_batch: usize) -> Box<FairnessPredicate> {
    Box::new(move |to_order| to_order.iter().take(max_batch).cloned().collect())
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

/// Signs using the private key of a replica to simplify tests.
pub struct MockDecisionSigner<'a> {
    key: &'a PrivateKey,
}

impl<'a> Signer<Decision> for MockDecisionSigner<'a> {
    fn sign(&self, decision: &Decision) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        self.key.sign(decision)
    }
}

pub fn signed_decision(
    decision: Decision, key: &PrivateKey,
) -> Result<Signed<Decision>, Box<dyn Error + Send + Sync>> {
    let signature = MockDecisionSigner { key }.sign(&decision)?;
    Ok(Signed::<Decision>::new(decision, signature))
}

/// Verifies using the public key of the signer replica to simplify tests.
pub struct MockDecisionVerifier {
    pub replicas: Trusted,
}

impl Verifier<Decision> for MockDecisionVerifier {
    fn verify(
        &self, decision: &Decision, signature: &[u8],
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let Some(key) = self.replicas.public_key(*decision.replica()) else {
            return Err("Pubkey not found".into());
        };
        key.verify(decision, signature)
    }
}
