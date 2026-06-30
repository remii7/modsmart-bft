use crate::p2p::peer::{
    BroadcastResultHandle, ConnectionError, Message, MessageWithSource, Peer, SendResultHandle,
    TaskError,
};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use std::{error::Error, net::SocketAddr, sync::Arc};

use tokio::sync::mpsc::error::SendError;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const QUINN_RECV_BOUND: usize = 64 * 1024;
const PEER_CHANNEL_BUFFER: usize = 64;
const CONNECTION_TIMEOUT: Duration = Duration::from_millis(500);

/// [`Peer`] implementation based on the QUIC protocol. Uses the `quinn` library.
#[derive(Clone)]
pub struct QuicPeer {
    addr: SocketAddr,
    endpoint: Arc<quinn::Endpoint>,
    tx_sender: mpsc::Sender<SenderProtocol>,
}

impl QuicPeer {
    /// Creates a new [`QuicPeer`] instance whose endpoint will be bound to `bind_addr`.
    ///
    /// Two async tasks will be spawned: a receiver task that listens for incoming connections
    /// and routes received messages to `to_handle`, and a sender task for transmitting messages
    /// to other peers. The receiver will also spawn a new task for each incoming connection.
    ///
    /// # Errors
    ///
    /// This function will return an error if the [`quinn::Endpoint`] configuration fails.
    pub fn new(
        bind_addr: SocketAddr, server_config: quinn::ServerConfig,
        client_config: quinn::ClientConfig, tx_handle: mpsc::Sender<MessageWithSource>,
    ) -> Result<Self, Box<dyn Error>> {
        let (tx_sender, rx_sender) = mpsc::channel(PEER_CHANNEL_BUFFER);
        let mut endpoint = quinn::Endpoint::server(server_config, bind_addr)?;
        endpoint.set_default_client_config(client_config);
        let endpoint = Arc::new(endpoint);

        let ep = endpoint.clone();
        tokio::spawn(async move {
            ReceiverActor::new(tx_handle, ep).run().await;
        });
        tokio::spawn(async move {
            SenderActor::new(rx_sender).run().await;
        });

        Ok(QuicPeer { addr: bind_addr, endpoint, tx_sender })
    }
}

impl Peer for QuicPeer {
    fn send(
        &self, to: SocketAddr, hostname: &str, data: Message,
    ) -> Result<SendResultHandle, TaskError> {
        let ep = self.endpoint.clone();
        let hn = hostname.to_string();
        let tx_sender_ = self.tx_sender.clone();

        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let (tx_result, rx_result) = oneshot::channel();
            let res = tx_sender_.send(SenderProtocol::Connect { to, hn, ep, tx_result }).await;
            if res.is_err() || rx_result.await.is_err() {
                let _ = tx.send(Err(TaskError::from(ConnectionError(to))));
                return;
            }

            let (tx_result, rx_result) = oneshot::channel();
            let res = tx_sender_.send(SenderProtocol::Send { to, data, tx_result }).await;
            if res.is_ok()
                && let Ok(Ok(())) = rx_result.await
            {
                let _ = tx.send(Ok(()));
                return;
            }
            let _ = tx.send(Err(TaskError::from(SendError(to))));
        });

        Ok(Box::pin(
            async move { rx.await.unwrap_or_else(|_| Err(TaskError::from(SendError(to)))) },
        ))
    }

    fn broadcast(
        &self, peers: &[SocketAddr], hostname: &str, data: Message,
    ) -> BroadcastResultHandle {
        let mut results = Vec::with_capacity(peers.len());
        for &to in peers {
            let data = data.clone();
            results.push(self.send(to, hostname, data));
        }
        results
    }

    fn address(&self) -> SocketAddr {
        self.addr
    }
}

enum SenderProtocol {
    Connect {
        to: SocketAddr,
        hn: String,
        ep: Arc<quinn::Endpoint>,
        tx_result: oneshot::Sender<Result<(), TaskError>>,
    },
    Send {
        to: SocketAddr,
        data: Message,
        tx_result: oneshot::Sender<Result<(), TaskError>>,
    },
}

struct SenderActor {
    connections: HashMap<SocketAddr, quinn::Connection>,
    rx_handle: mpsc::Receiver<SenderProtocol>,
}

impl SenderActor {
    fn new(rx_handle: mpsc::Receiver<SenderProtocol>) -> Self {
        SenderActor { rx_handle, connections: HashMap::new() }
    }

    async fn run(&mut self) {
        while let Some(msg) = self.rx_handle.recv().await {
            self.handle_message(msg).await;
        }
    }

    async fn handle_message(&mut self, msg: SenderProtocol) {
        match msg {
            SenderProtocol::Connect { to, hn, ep, tx_result } => {
                if let Some(conn) = self.connections.get(&to)
                    && conn.close_reason().is_none()
                {
                    let _ = tx_result.send(Ok(()));
                    return;
                }
                let Ok(conn) = self.try_connect(to, &ep, &hn).await else {
                    let _ = tx_result.send(Err(TaskError::from(ConnectionError(to))));
                    return;
                };
                self.connections.insert(to, conn);
                let _ = tx_result.send(Ok(()));
            }
            SenderProtocol::Send { to, data, tx_result } => {
                let _ = tx_result.send(self.try_send(to, data).await);
            }
        }
    }

    async fn try_connect(
        &self, to: SocketAddr, ep: &quinn::Endpoint, hn: &str,
    ) -> Result<quinn::Connection, TaskError> {
        Ok(timeout(CONNECTION_TIMEOUT, ep.connect(to, hn)?).await??)
    }

    async fn try_send(&self, to: SocketAddr, msg: Message) -> Result<(), TaskError> {
        if let Some(conn) = self.connections.get(&to) {
            let mut stream = conn.open_uni().await?;
            stream.write_all(&msg).await?;
            stream.finish()?;
            Ok(())
        } else {
            Err(TaskError::from(ConnectionError(to)))
        }
    }
}

struct ReceiverActor {
    known_peers: HashSet<SocketAddr>,
    tx_handle: mpsc::Sender<MessageWithSource>,
    endpoint: Arc<quinn::Endpoint>,
}

impl ReceiverActor {
    fn new(tx_handle: mpsc::Sender<MessageWithSource>, endpoint: Arc<quinn::Endpoint>) -> Self {
        ReceiverActor { known_peers: HashSet::default(), tx_handle, endpoint }
    }

    async fn run(&mut self) {
        let (tx_forget, mut rx_forget) = mpsc::channel::<SocketAddr>(PEER_CHANNEL_BUFFER);
        loop {
            tokio::select! {
                Some(addr) = rx_forget.recv() => {
                    self.known_peers.remove(&addr);
                },
                Some(incoming) = self.endpoint.accept() => {
                    let Ok(connection) = incoming.await.inspect_err(|e| log::error!("{e}")) else {
                        continue;
                    };
                    if !self.known_peers.insert(connection.remote_address()) {
                        connection.close(quinn::VarInt::from_u32(1), b"Already established");
                        continue;
                    }
                    let tx_handle = self.tx_handle.clone();
                    let tx_forget = tx_forget.clone();
                    tokio::spawn(Self::on_connection(connection, tx_handle, tx_forget));
                },
            }
        }
    }

    async fn on_connection(
        connection: quinn::Connection, tx_handle: mpsc::Sender<MessageWithSource>,
        tx_forget: mpsc::Sender<SocketAddr>,
    ) {
        let addr = connection.remote_address();
        let _: Result<(), TaskError> = async move {
            while let Ok(mut recv) = connection.accept_uni().await {
                let data = recv.read_to_end(QUINN_RECV_BOUND).await?;
                tx_handle
                    .send(MessageWithSource { data, source: connection.remote_address() })
                    .await?;
            }
            Ok(())
        }
        .await;
        let _ = tx_forget.send(addr).await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use crate::p2p::{peer::Peer, quic::tests::helpers::*};

    const TEST_STRING: &str = "test";

    #[tokio::test]
    async fn send_fails_if_peer_is_unavailable() {
        let certs = generate_certs(2);
        let (_, peer1) = local_peer(&certs, 0).unwrap();
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6000);

        let res = peer1.send(other, HOSTNAME, TEST_STRING.as_bytes().to_vec()).unwrap();
        assert!(res.await.is_err());
    }

    #[tokio::test]
    async fn send_fails_if_peer_certificate_is_unknown() {
        let cert_set1 = generate_certs(1);
        let cert_set2 = generate_certs(1);
        let (_, peer1) = local_peer_with_port(5000, &cert_set1, 0).unwrap();
        let (_, peer2) = local_peer_with_port(5001, &cert_set2, 0).unwrap();

        let res = peer1.send(peer2.address(), HOSTNAME, TEST_STRING.as_bytes().to_vec()).unwrap();
        assert!(res.await.is_err());
    }

    #[tokio::test]
    async fn send_to_live_peer() {
        let certs = generate_certs(2);
        let (_, peer1) = local_peer(&certs, 0).unwrap();
        let (mut rx2, peer2) = local_peer(&certs, 1).unwrap();

        tokio::task::yield_now().await;
        let _ =
            peer1.send(peer2.address(), HOSTNAME, TEST_STRING.as_bytes().to_vec()).unwrap().await;
        assert_eq!(String::from_utf8(rx2.recv().await.unwrap().data).unwrap(), TEST_STRING);
    }

    #[tokio::test]
    async fn broadcast_fails_if_peers_are_unavailable() {
        let certs = generate_certs(2);
        let (_, peer1) = local_peer(&certs, 0).unwrap();
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6000);

        let results = peer1.broadcast(&[other], HOSTNAME, TEST_STRING.as_bytes().to_vec());
        for r in results {
            assert!(r.unwrap().await.is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_fails_if_certificates_are_unknown() {
        let cert_set1 = generate_certs(1);
        let cert_set2 = generate_certs(1);
        let (_, peer1) = local_peer_with_port(5000, &cert_set1, 0).unwrap();
        let (_, peer2) = local_peer_with_port(5001, &cert_set2, 0).unwrap();

        let to = [peer2.address()];
        let results = peer1.broadcast(&to, HOSTNAME, TEST_STRING.as_bytes().to_vec());
        for r in results {
            assert!(r.unwrap().await.is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_to_live_peers() {
        let certs = generate_certs(3);
        let (_, peer1) = local_peer(&certs, 0).unwrap();
        let (mut rx2, peer2) = local_peer(&certs, 1).unwrap();
        let (mut rx3, peer3) = local_peer(&certs, 2).unwrap();
        let addrs = [peer1.address(), peer2.address(), peer3.address()];

        let results = peer1.broadcast(&addrs, HOSTNAME, TEST_STRING.as_bytes().to_vec());
        for r in results {
            assert!(r.unwrap().await.is_ok());
        }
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

        use crate::{
            p2p::{
                peer::{MessageWithSource, Peer},
                quic::QuicPeer,
            },
            tests::common::{derive_certs, generate_key_pair},
        };

        pub(crate) const HOSTNAME: &str = "localhost";
        const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
        const BASE_PORT: u16 = 5000;

        pub(crate) fn generate_certs(
            count: usize,
        ) -> Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
            (0..count).map(|_| generate_key_pair()).map(|p| derive_certs(&p)).collect()
        }

        pub(crate) fn local_peer(
            certs: &Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>, idx: usize,
        ) -> Result<(mpsc::Receiver<MessageWithSource>, impl Peer), Box<dyn Error>> {
            local_peer_with_port(BASE_PORT + idx as u16, certs, idx)
        }

        pub(crate) fn local_peer_with_port(
            port: u16, certs: &Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>,
            idx: usize,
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
            let client_config =
                quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
            let (tx, rx) = mpsc::channel(32);

            Ok((rx, QuicPeer::new(addr, server_config, client_config, tx)?))
        }
    }
}
