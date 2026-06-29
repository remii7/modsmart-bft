use std::time::Duration;

use ed25519_dalek::pkcs8::DecodePrivateKey;
use quinn::rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rcgen::{CertificateParams, KeyPair};

use crate::{
    trust::{PrivateKey, PublicKey},
    types::FairnessPredicate,
};

pub(crate) const HOSTNAME: &str = "localhost";

pub(crate) fn mock_fair(max_batch: usize) -> Box<FairnessPredicate> {
    Box::new(move |to_order| to_order.iter().take(max_batch).copied().collect())
}

pub(crate) fn generate_key_pair() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap()
}

pub(crate) fn derive_private_public_keys(pair: &KeyPair) -> (PrivateKey, PublicKey) {
    let signing_key = ed25519_dalek::SigningKey::from_pkcs8_der(&pair.serialize_der()).unwrap();
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

pub(crate) fn derive_certs(
    pair: &KeyPair,
) -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
    let params = CertificateParams::new(vec![HOSTNAME.to_string()]).unwrap();
    let cert_der = params.self_signed(pair).unwrap().der().clone();
    let pkcs8 = PrivatePkcs8KeyDer::from(pair.serialize_der());
    (cert_der, pkcs8)
}

pub(crate) async fn assert_task_does_not_panic(
    handle: tokio::task::JoinHandle<()>, wait: Duration,
) {
    tokio::time::sleep(wait).await;
    handle.abort();
    match handle.await {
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
