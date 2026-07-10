use crate::p2p::peer::{
    BroadcastResultHandle, ConnectionError, Contact, Message, Peer, SendResultHandle, TaskError,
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
pub struct QuicPeer {
    addr: SocketAddr,
    endpoint: Arc<quinn::Endpoint>,
    tx_sender: mpsc::Sender<SenderProtocol>,
    rx_handle: mpsc::Receiver<Message>,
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
        client_config: quinn::ClientConfig,
    ) -> Result<Self, Box<dyn Error>> {
        let (tx_sender, rx_sender) = mpsc::channel(PEER_CHANNEL_BUFFER);
        let mut endpoint = quinn::Endpoint::server(server_config, bind_addr)?;
        endpoint.set_default_client_config(client_config);
        let endpoint = Arc::new(endpoint);

        let ep = endpoint.clone();
        let (tx_handle, rx_handle) = mpsc::channel(PEER_CHANNEL_BUFFER);
        tokio::spawn(async move {
            ReceiverActor::new(tx_handle, ep).run().await;
        });
        tokio::spawn(async move {
            SenderActor::new(rx_sender).run().await;
        });

        Ok(QuicPeer { addr: bind_addr, endpoint, tx_sender, rx_handle })
    }
}

impl Peer for QuicPeer {
    fn rx(&mut self) -> &mut mpsc::Receiver<Message> {
        &mut self.rx_handle
    }

    fn send(&self, to: Contact, data: Vec<u8>) -> SendResultHandle {
        use SenderProtocol::{Connect, Send};

        let ep = self.endpoint.clone();
        let tx_sender = self.tx_sender.clone();
        let Contact { address, hostname } = to;

        tokio::spawn(async move {
            let exec = async move |msg, rx_result| -> Result<(), TaskError> {
                let () = tx_sender.send(msg).await?;
                rx_result.await?
            };

            let (tx, rx) = oneshot::channel();
            if let e @ Err(_) = exec(Connect { address, hostname, ep, tx_result: tx }, rx).await {
                return e;
            }
            let (tx, rx) = oneshot::channel();
            if let e @ Err(_) = exec(Send { address, data, tx_result: tx }, rx).await {
                return e;
            }
            Ok(())
        })
    }

    fn broadcast(&self, peers: &[Contact], data: &[u8]) -> BroadcastResultHandle {
        let mut results = Vec::with_capacity(peers.len());
        for to in peers.iter().cloned() {
            results.push(self.send(to, data.to_owned()));
        }
        results
    }

    fn address(&self) -> SocketAddr {
        self.addr
    }
}

enum SenderProtocol {
    Connect {
        address: SocketAddr,
        hostname: String,
        ep: Arc<quinn::Endpoint>,
        tx_result: oneshot::Sender<Result<(), TaskError>>,
    },
    Send {
        address: SocketAddr,
        data: Vec<u8>,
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
            SenderProtocol::Connect { address, hostname, ep, tx_result } => {
                if let Some(conn) = self.connections.get(&address)
                    && conn.close_reason().is_none()
                {
                    let _ = tx_result.send(Ok(()));
                    return;
                }
                let Ok(conn) = self.try_connect(address, &ep, &hostname).await else {
                    let _ = tx_result.send(Err(TaskError::from(ConnectionError(address))));
                    return;
                };
                self.connections.insert(address, conn);
                let _ = tx_result.send(Ok(()));
            }
            SenderProtocol::Send { address, data, tx_result } => {
                let send_res = self.try_send(address, &data).await;
                let _ = tx_result.send(send_res);
            }
        }
    }

    async fn try_connect(
        &self, to: SocketAddr, ep: &quinn::Endpoint, hn: &str,
    ) -> Result<quinn::Connection, TaskError> {
        Ok(timeout(CONNECTION_TIMEOUT, ep.connect(to, hn)?).await??)
    }

    async fn try_send(&self, to: SocketAddr, msg: &[u8]) -> Result<(), TaskError> {
        if let Some(conn) = self.connections.get(&to) {
            let mut stream = conn.open_uni().await?;
            stream.write_all(msg).await?;
            stream.finish()?;
            Ok(())
        } else {
            Err(TaskError::from(SendError(to)))
        }
    }
}

struct ReceiverActor {
    known_peers: HashSet<SocketAddr>,
    tx_handle: mpsc::Sender<Message>,
    endpoint: Arc<quinn::Endpoint>,
}

impl ReceiverActor {
    fn new(tx_handle: mpsc::Sender<Message>, endpoint: Arc<quinn::Endpoint>) -> Self {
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
        connection: quinn::Connection, tx_handle: mpsc::Sender<Message>,
        tx_forget: mpsc::Sender<SocketAddr>,
    ) {
        let addr = connection.remote_address();
        let _: Result<(), TaskError> = async move {
            while let Ok(mut recv) = connection.accept_uni().await {
                let data = recv.read_to_end(QUINN_RECV_BOUND).await?;
                tx_handle.send(Message { data, source: connection.remote_address() }).await?;
            }
            Ok(())
        }
        .await;
        let _ = tx_forget.send(addr).await;
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        p2p::{
            peer::{Contact, Peer},
            quic::tests::helpers::*,
        },
        tests::common::HOSTNAME,
    };

    const TEST_STRING: &str = "test";

    #[tokio::test]
    async fn send_fails_if_peer_is_unavailable() {
        let certs = generate_certs(2);
        let peer1 = local_peer(&certs, 0).unwrap();
        let other = Contact::new("127.0.0.1:6000".parse().unwrap(), HOSTNAME.to_string());

        let res = peer1.send(other, TEST_STRING.as_bytes().to_vec());
        assert!(res.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn send_fails_if_peer_certificate_is_unknown() {
        let cert_set1 = generate_certs(1);
        let cert_set2 = generate_certs(1);
        let peer1 = local_peer_with_port(5000, &cert_set1, 0).unwrap();
        let peer2 = local_peer_with_port(5001, &cert_set2, 0).unwrap();
        let peer2_contact = Contact::new(peer2.address(), HOSTNAME.to_string());

        let res = peer1.send(peer2_contact, TEST_STRING.as_bytes().to_vec());
        assert!(res.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn send_to_live_peer() {
        let certs = generate_certs(2);
        let peer1 = local_peer(&certs, 0).unwrap();
        let mut peer2 = local_peer(&certs, 1).unwrap();
        let peer2_contact = Contact::new(peer2.address(), HOSTNAME.to_string());

        tokio::task::yield_now().await;
        peer1.send(peer2_contact, TEST_STRING.as_bytes().to_vec());
        assert_eq!(String::from_utf8(peer2.rx().recv().await.unwrap().data).unwrap(), TEST_STRING);
    }

    #[tokio::test]
    async fn broadcast_fails_if_peers_are_unavailable() {
        let certs = generate_certs(2);
        let peer1 = local_peer(&certs, 0).unwrap();
        let other = Contact::new("127.0.0.1:6000".parse().unwrap(), HOSTNAME.to_string());

        let results = peer1.broadcast(&[other], TEST_STRING.as_bytes());
        for r in results {
            assert!(r.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_fails_if_certificates_are_unknown() {
        let cert_set1 = generate_certs(1);
        let cert_set2 = generate_certs(1);
        let peer1 = local_peer_with_port(5000, &cert_set1, 0).unwrap();
        let peer2 = local_peer_with_port(5001, &cert_set2, 0).unwrap();

        let to = [Contact::new(peer2.address(), HOSTNAME.to_string())];
        let results = peer1.broadcast(&to, TEST_STRING.as_bytes());
        for r in results {
            assert!(r.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_to_live_peers() {
        let certs = generate_certs(3);
        let mut peers = (0..=2).map(|id| local_peer(&certs, id).unwrap()).collect::<Vec<_>>();
        let contacts: Vec<Contact> =
            peers.iter().map(|p| Contact::new(p.address(), HOSTNAME.to_string())).collect();
        let [peer1, peer2, peer3] = peers.as_mut_slice() else { panic!() };

        let results = peer1.broadcast(&contacts, TEST_STRING.as_bytes());
        for r in results {
            assert!(r.await.unwrap().is_ok());
        }
        assert_eq!(String::from_utf8(peer2.rx().recv().await.unwrap().data).unwrap(), TEST_STRING);
        assert_eq!(String::from_utf8(peer3.rx().recv().await.unwrap().data).unwrap(), TEST_STRING);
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

        use crate::{
            p2p::{peer::Peer, quic::QuicPeer},
            tests::common::{derive_certs, generate_key_pair},
        };

        const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
        const BASE_PORT: u16 = 5000;

        pub(crate) fn generate_certs(
            count: usize,
        ) -> Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
            (0..count).map(|_| generate_key_pair()).map(|p| derive_certs(&p)).collect()
        }

        pub(crate) fn local_peer(
            certs: &Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>, idx: usize,
        ) -> Result<impl Peer, Box<dyn Error>> {
            local_peer_with_port(BASE_PORT + idx as u16, certs, idx)
        }

        pub(crate) fn local_peer_with_port(
            port: u16, certs: &Vec<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>,
            idx: usize,
        ) -> Result<impl Peer, Box<dyn Error>> {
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

            QuicPeer::new(addr, server_config, client_config)
        }
    }
}
