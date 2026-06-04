use crate::p2p::{
    peer::{Peer, UnknownPeerError},
    tests::helpers::*,
};

const TEST_STRING: &str = "test";

#[tokio::test]
async fn connect_fails_if_peer_certificate_is_unknown() {
    let cert_set1 = generate_certs(1);
    let cert_set2 = generate_certs(1);
    let (_, peer1) = local_peer_with_port(5000, &cert_set1, 0).unwrap();
    let (_, peer2) = local_peer_with_port(5001, &cert_set2, 0).unwrap();

    assert!(peer1.connect(peer2.address(), "localhost").await.is_err());
}

#[tokio::test]
async fn send_fails_if_not_connected_to_other_peer() {
    let certs = generate_certs(2);
    let (_, peer1) = local_peer(&certs, 0).unwrap();
    let (_, peer2) = local_peer(&certs, 1).unwrap();

    assert!(
        peer1
            .send(peer2.address(), TEST_STRING.as_bytes().to_vec())
            .await
            .unwrap()
            .await
            .unwrap()
            .is_err_and(|e| e.downcast::<UnknownPeerError>().is_ok())
    );

    peer1.connect(peer2.address(), "localhost").await.unwrap();
    tokio::task::yield_now().await;

    assert!(
        peer2
            .send(peer1.address(), TEST_STRING.as_bytes().to_vec())
            .await
            .unwrap()
            .await
            .unwrap()
            .is_err_and(|e| e.downcast::<UnknownPeerError>().is_ok())
    );
}

#[tokio::test]
async fn send_after_establishing_connection() {
    let certs = generate_certs(2);
    let (_, peer1) = local_peer(&certs, 0).unwrap();
    let (mut rx2, peer2) = local_peer(&certs, 1).unwrap();

    peer1.connect(peer2.address(), "localhost").await.unwrap();
    tokio::task::yield_now().await;
    peer1.send(peer2.address(), TEST_STRING.as_bytes().to_vec()).await.unwrap();
    assert_eq!(String::from_utf8(rx2.recv().await.unwrap().data).unwrap(), TEST_STRING);
}

#[tokio::test]
async fn broadcast_does_nothing_if_no_peers_are_connected() {
    let certs = generate_certs(2);
    let (_, peer1) = local_peer(&certs, 0).unwrap();
    let (mut rx2, _) = local_peer(&certs, 1).unwrap();

    let errors = peer1.broadcast(TEST_STRING.as_bytes().to_vec()).await.unwrap();
    assert!(errors.await.unwrap().is_empty());
    assert!(rx2.try_recv().is_err());
}

#[tokio::test]
async fn broadcast_after_establishing_connection() {
    let certs = generate_certs(3);
    let (_, peer1) = local_peer(&certs, 0).unwrap();
    let (mut rx2, peer2) = local_peer(&certs, 1).unwrap();
    let (mut rx3, peer3) = local_peer(&certs, 2).unwrap();

    peer1.connect(peer2.address(), "localhost").await.unwrap();
    peer1.connect(peer3.address(), "localhost").await.unwrap();

    let errors = peer1.broadcast(TEST_STRING.as_bytes().to_vec()).await.unwrap();
    assert!(errors.await.unwrap().is_empty());
    assert_eq!(String::from_utf8(rx2.recv().await.unwrap().data).unwrap(), TEST_STRING);
    assert_eq!(String::from_utf8(rx3.recv().await.unwrap().data).unwrap(), TEST_STRING);
}

mod helpers {
    use std::{
        error::Error,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
    };

    use quinn::rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    };
    use tokio::sync::mpsc;

    use crate::p2p::{
        peer::{MessageWithSource, Peer},
        quic::QuicPeer,
    };

    const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
    const BASE_PORT: u16 = 5000;

    pub(crate) fn generate_certs(
        count: usize,
    ) -> Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
        (0..count).map(|_| generate_self_signed_cert().unwrap()).collect()
    }

    // https://quinn-rs.github.io/quinn/quinn/certificate.html#self-signed-certificates
    fn generate_self_signed_cert()
    -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>), Box<dyn Error>> {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
        let cert_der = CertificateDer::from(cert.cert);
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        Ok((cert_der, key))
    }

    pub(crate) fn local_peer(
        certs: &Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>, idx: usize,
    ) -> Result<(mpsc::Receiver<MessageWithSource>, impl Peer), Box<dyn Error>> {
        local_peer_with_port(BASE_PORT + idx as u16, certs, idx)
    }

    pub(crate) fn local_peer_with_port(
        port: u16, certs: &Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>, idx: usize,
    ) -> Result<(mpsc::Receiver<MessageWithSource>, impl Peer), Box<dyn Error>> {
        let addr = SocketAddr::new(IpAddr::V4(HOST), port);
        let roots = {
            let mut out = rustls::RootCertStore::empty();
            for (cert, _) in certs {
                let _ = out.add(cert.clone());
            }
            out
        };
        let server_config = quinn::ServerConfig::with_single_cert(
            vec![certs[idx].0.clone()],
            PrivateKeyDer::from(certs[idx].1.clone_key()),
        )
        .unwrap();
        let client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
        let (tx, rx) = mpsc::channel(32);

        Ok((rx, QuicPeer::new(addr, server_config, client_config, tx)?))
    }
}
