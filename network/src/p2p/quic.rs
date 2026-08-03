use crate::crypto::signing::{CertificateDer, PrivateKey};
use crate::p2p::peer::{
    BroadcastResultHandle, Message, Peer, PeerReceiver, PeerSender, SendResultHandle, TaskError,
    TaskErrorType,
};

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use std::{error::Error, net::SocketAddr, sync::Arc};

use tokio::sync::mpsc::error::SendError;
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;

const QUINN_RECV_BOUND: usize = 64 * 1024;
const PEER_CHANNEL_BUFFER: usize = 64;
const CONNECTION_TIMEOUT: Duration = Duration::from_millis(500);

pub use quinn::ClientConfig;
pub use quinn::ServerConfig;

type ConnectionId = usize;

/// [`PeerSender`] implementation based on the QUIC protocol. Uses the `quinn` library.
#[derive(Clone)]
pub struct QuicSender {
    addr: SocketAddr,
    endpoint: Arc<quinn::Endpoint>,
    hostnames_table: Arc<HashMap<SocketAddr, String>>,
    tx_sender: mpsc::Sender<SenderProtocol>,
}

/// [`PeerReceiver`] implementation that routes incoming messages through an mpsc channel.
pub struct SimpleReceiver {
    rx_handle: mpsc::Receiver<Message>,
}

/// Combines [`QuicSender`] and [`SimpleReceiver`].
pub struct QuicPeer {
    sender: QuicSender,
    receiver: SimpleReceiver,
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
        bind_addr: SocketAddr, server_config: ServerConfig, client_config: ClientConfig,
        hostnames_table: HashMap<SocketAddr, String>,
    ) -> Result<Self, Box<dyn Error>> {
        let mut endpoint = quinn::Endpoint::server(server_config, bind_addr)?;
        endpoint.set_default_client_config(client_config);

        let (tx_handle, rx_handle) = mpsc::channel(PEER_CHANNEL_BUFFER);
        let (tx_sender, rx_sender) = mpsc::channel(PEER_CHANNEL_BUFFER);
        let endpoint = Arc::new(endpoint);
        let ep = endpoint.clone();
        tokio::spawn(async move {
            ReceiverActor::new(tx_handle, ep).run().await;
        });
        tokio::spawn(async move {
            SenderActor::new(rx_sender).run().await;
        });

        let hostnames_table = Arc::new(hostnames_table);
        Ok(QuicPeer {
            sender: QuicSender { addr: bind_addr, endpoint, hostnames_table, tx_sender },
            receiver: SimpleReceiver { rx_handle },
        })
    }

    /// Creates a peer identified by a self-signed certificate `own_cert` and that will trust a
    /// fixed set of remote peers with certificates `certs`. Calls [`QuicPeer::new`].
    ///
    /// # Errors
    ///
    /// This function will return an error if the [`quinn::Endpoint`] configuration fails.
    pub fn with_single_cert_configs(
        bind_addr: SocketAddr, certs: &[CertificateDer<'static>],
        hostnames_table: HashMap<SocketAddr, String>, key: &PrivateKey,
        own_cert: &CertificateDer<'static>,
    ) -> Result<Self, Box<dyn Error>> {
        let (server_config, client_config) = util::single_cert_configs(certs, key, own_cert)?;
        Self::new(bind_addr, server_config, client_config, hostnames_table)
    }

    /// Clones the [`PeerSender`] component of this peer.
    #[must_use]
    pub fn clone_sender(&self) -> QuicSender {
        self.sender.clone()
    }
}

impl Peer for QuicPeer {}

impl PeerReceiver for QuicPeer {
    #[inline]
    fn rx(&mut self) -> &mut mpsc::Receiver<Message> {
        self.receiver.rx()
    }
}

impl PeerSender for QuicPeer {
    #[inline]
    fn send(&self, to: SocketAddr, data: Vec<u8>) -> SendResultHandle {
        self.sender.send(to, data)
    }

    #[inline]
    fn broadcast(&self, peers: &[SocketAddr], data: &[u8]) -> BroadcastResultHandle {
        self.sender.broadcast(peers, data)
    }

    #[inline]
    fn address(&self) -> SocketAddr {
        self.sender.address()
    }
}

impl PeerReceiver for SimpleReceiver {
    fn rx(&mut self) -> &mut mpsc::Receiver<Message> {
        &mut self.rx_handle
    }
}

impl PeerSender for QuicSender {
    fn send(&self, address: SocketAddr, data: Vec<u8>) -> SendResultHandle {
        use SenderProtocol::{AddConnection, IsConnected, Send};

        let ep = self.endpoint.clone();
        let tx_command = self.tx_sender.clone();
        let hostnames = self.hostnames_table.clone();

        tokio::spawn(async move {
            let (tx_connected, rx_connected) = oneshot::channel();
            let () = tx_command.send(IsConnected { address, tx_result: tx_connected }).await?;
            if !rx_connected.await? {
                let hostname =
                    hostnames.get(&address).ok_or(TaskErrorType::UnknownPeer(address))?;
                let Ok(connection) = try_connect(address, &ep, hostname).await else {
                    return Err(TaskError::from(TaskErrorType::ConnectionFailed(address)));
                };
                let () = tx_command.send(AddConnection { address, connection }).await?;
            }

            let (tx_send_result, rx_send_result) = oneshot::channel();
            let () = tx_command.send(Send { address, data, tx_result: tx_send_result }).await?;
            rx_send_result.await?
        })
    }

    fn broadcast(&self, peers: &[SocketAddr], data: &[u8]) -> BroadcastResultHandle {
        let mut results = Vec::with_capacity(peers.len());
        for to in peers {
            results.push(self.send(*to, data.to_owned()));
        }
        results
    }

    fn address(&self) -> SocketAddr {
        self.addr
    }
}

#[inline]
async fn try_connect(
    to: SocketAddr, ep: &quinn::Endpoint, hostname: &str,
) -> Result<quinn::Connection, TaskError> {
    Ok(timeout(CONNECTION_TIMEOUT, ep.connect(to, hostname)?).await??)
}

enum SenderProtocol {
    IsConnected { address: SocketAddr, tx_result: oneshot::Sender<bool> },
    AddConnection { address: SocketAddr, connection: quinn::Connection },
    Send { address: SocketAddr, data: Vec<u8>, tx_result: oneshot::Sender<Result<(), TaskError>> },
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

    #[inline]
    async fn handle_message(&mut self, msg: SenderProtocol) {
        match msg {
            SenderProtocol::IsConnected { address, tx_result } => {
                match self.connections.get(&address) {
                    Some(connection) => {
                        let _ = tx_result.send(connection.close_reason().is_none());
                    }
                    _ => {
                        let _ = tx_result.send(false);
                    }
                }
            }
            SenderProtocol::AddConnection { address, connection } => {
                self.connections.insert(address, connection);
            }
            SenderProtocol::Send { address, data, tx_result } => {
                let send_result = self.try_send(address, &data).await;
                let _ = tx_result.send(send_result);
            }
        }
    }

    #[inline]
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
    known_peers: HashSet<ConnectionId>,
    tx_handle: mpsc::Sender<Message>,
    endpoint: Arc<quinn::Endpoint>,
}

impl ReceiverActor {
    fn new(tx_handle: mpsc::Sender<Message>, endpoint: Arc<quinn::Endpoint>) -> Self {
        ReceiverActor { known_peers: HashSet::default(), tx_handle, endpoint }
    }

    async fn run(&mut self) {
        let (tx_forget, mut rx_forget) = mpsc::channel::<ConnectionId>(PEER_CHANNEL_BUFFER);
        loop {
            tokio::select! {
                Some(connection_id) = rx_forget.recv() => {
                    self.known_peers.remove(&connection_id);
                },
                Some(incoming) = self.endpoint.accept() => {
                    let Ok(connection) = incoming.await.inspect_err(|e| log::error!("{e}")) else {
                        continue;
                    };
                    if !self.known_peers.insert(connection.stable_id()) {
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

    #[inline]
    async fn on_connection(
        connection: quinn::Connection, tx_handle: mpsc::Sender<Message>,
        tx_forget: mpsc::Sender<ConnectionId>,
    ) {
        let connection_id = connection.stable_id();
        let _: Result<(), TaskError> = async move {
            while let Ok(mut recv) = connection.accept_uni().await {
                let data = recv.read_to_end(QUINN_RECV_BOUND).await?;
                let id =
                    connection.peer_identity().map(Box::<dyn Any>::downcast::<Vec<CertificateDer>>);
                // TODO Clean this up
                let id: CertificateDer<'static> = id.unwrap().unwrap().remove(0);
                tx_handle.send(Message { data, source: id }).await?;
            }
            Ok(())
        }
        .await;
        let _ = tx_forget.send(connection_id).await;
    }
}

mod util {
    use std::{error::Error, sync::Arc};

    use crate::crypto::signing::{CertificateDer, PrivateKey, PrivatePkcs8KeyDer};
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use quinn::rustls::{self, pki_types::PrivateKeyDer};
    use rustls::server::WebPkiClientVerifier;

    use crate::p2p::quic::{ClientConfig, ServerConfig};

    /// Generates a single-cert [`ServerConfig`] and a [`ClientConfig`] trusting the given
    /// certificates.
    pub fn single_cert_configs(
        certs: &[CertificateDer<'static>], key: &PrivateKey, own_cert: &CertificateDer<'static>,
    ) -> Result<(ServerConfig, ClientConfig), Box<dyn Error>> {
        let roots = Arc::new({
            let mut roots = rustls::RootCertStore::empty();
            for cert in certs {
                let _ = roots.add(cert.clone());
            }
            roots
        });
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.0.to_pkcs8_der()?.as_bytes().to_owned(),
        ));
        let server_config = rustls::ServerConfig::builder()
            .with_client_cert_verifier(WebPkiClientVerifier::builder(roots.clone()).build()?)
            .with_single_cert(vec![own_cert.clone()], key_der.clone_key())?;
        let server_config = ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_config)?,
        ));
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(vec![own_cert.clone()], key_der)?;
        let client_config = ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(client_config)?,
        ));

        Ok((server_config, client_config))
    }
}

#[cfg(test)]
mod tests {
    use crate::p2p::{
        peer::{PeerReceiver, PeerSender},
        quic::tests::helpers::*,
    };

    const HOSTNAME: &str = "localhost";
    const TEST_STRING: &str = "test";

    #[tokio::test]
    async fn send_fails_if_peer_is_unavailable() {
        let certs = generate_cert_key_pairs(2);
        let ips = ["127.0.0.1:5000", "127.0.0.1:5001"];
        let hostname_map = create_hostname_map(&ips);
        let peer1 = local_peer(ips[0], &certs, 0, hostname_map).unwrap();
        let unknown = "127.0.0.1:6000".parse().unwrap();

        let res = peer1.send(unknown, TEST_STRING.as_bytes().to_vec());
        assert!(res.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn send_fails_if_peer_certificate_is_unknown() {
        let cert_set1 = generate_cert_key_pairs(1);
        let cert_set2 = generate_cert_key_pairs(1);
        let ips = ["127.0.0.1:5000", "127.0.0.1:5001"];
        let hostname_map = create_hostname_map(&ips);
        let peer1 = local_peer_with_port(ips[0], &cert_set1, 0, hostname_map.clone()).unwrap();
        let peer2 = local_peer_with_port(ips[1], &cert_set2, 0, hostname_map.clone()).unwrap();

        let res = peer1.send(peer2.address(), TEST_STRING.as_bytes().to_vec());
        assert!(res.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn send_to_live_peer() {
        let certs = generate_cert_key_pairs(2);
        let ips = ["127.0.0.1:5000", "127.0.0.1:5001"];
        let hostname_map = create_hostname_map(&ips);
        let peer1 = local_peer(ips[0], &certs, 0, hostname_map.clone()).unwrap();
        let mut peer2 = local_peer(ips[1], &certs, 1, hostname_map.clone()).unwrap();

        tokio::task::yield_now().await;
        peer1.send(peer2.address(), TEST_STRING.as_bytes().to_vec());
        assert_eq!(String::from_utf8(peer2.rx().recv().await.unwrap().data).unwrap(), TEST_STRING);
    }

    #[tokio::test]
    async fn broadcast_fails_if_peers_are_unavailable() {
        let certs = generate_cert_key_pairs(2);
        let ips = ["127.0.0.1:5000", "127.0.0.1:5001"];
        let hostname_map = create_hostname_map(&ips);
        let peer1 = local_peer(ips[0], &certs, 0, hostname_map.clone()).unwrap();
        let unknown = "127.0.0.1:6000".parse().unwrap();

        let results = peer1.broadcast(&[unknown], TEST_STRING.as_bytes());
        for r in results {
            assert!(r.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_fails_if_certificates_are_unknown() {
        let cert_set1 = generate_cert_key_pairs(1);
        let cert_set2 = generate_cert_key_pairs(1);
        let ips = ["127.0.0.1:5000", "127.0.0.1:5001"];
        let hostname_map = create_hostname_map(&ips);
        let peer1 = local_peer_with_port(ips[0], &cert_set1, 0, hostname_map.clone()).unwrap();
        let peer2 = local_peer_with_port(ips[1], &cert_set2, 0, hostname_map.clone()).unwrap();

        let results = peer1.broadcast(&[peer2.address()], TEST_STRING.as_bytes());
        for r in results {
            assert!(r.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_to_live_peers() {
        let certs_keys = generate_cert_key_pairs(3);
        let ips = ["127.0.0.1:5000", "127.0.0.1:5001", "127.0.0.1:5002"];
        let hostname_map = create_hostname_map(&ips);

        let mut peers: Vec<_> = (0..=2)
            .map(|id| local_peer(ips[id], &certs_keys, id, hostname_map.clone()).unwrap())
            .collect();
        let addresses: Vec<_> = peers.iter().map(PeerSender::address).collect();
        let [peer1, peer2, peer3] = peers.as_mut_slice() else { panic!() };

        let results = peer1.broadcast(&addresses, TEST_STRING.as_bytes());
        for r in results {
            assert!(r.await.unwrap().is_ok());
        }
        assert_eq!(String::from_utf8(peer2.rx().recv().await.unwrap().data).unwrap(), TEST_STRING);
        assert_eq!(String::from_utf8(peer3.rx().recv().await.unwrap().data).unwrap(), TEST_STRING);
    }

    mod helpers {
        use std::{collections::HashMap, error::Error, net::SocketAddr};

        use crate::{
            crypto::{
                keygen::{derive_private_public_keys, generate_key_pair, self_signed_cert},
                signing::{CertificateDer, PrivateKey},
            },
            p2p::quic::tests::HOSTNAME,
        };

        use crate::p2p::{
            peer::{PeerReceiver, PeerSender},
            quic::QuicPeer,
        };

        pub(crate) fn generate_cert_key_pairs(
            n: usize,
        ) -> Vec<(CertificateDer<'static>, PrivateKey)> {
            (0..n)
                .map(|_| generate_key_pair())
                .map(|p| (self_signed_cert(&p, HOSTNAME), derive_private_public_keys(&p).0))
                .collect()
        }

        pub(crate) fn create_hostname_map(addrs: &[&str]) -> HashMap<SocketAddr, String> {
            addrs
                .iter()
                .map(|addr| (addr.parse::<SocketAddr>().unwrap(), HOSTNAME.to_owned()))
                .collect()
        }

        pub(crate) fn local_peer(
            addr: &str, certs: &Vec<(CertificateDer<'static>, PrivateKey)>, idx: usize,
            hostname_map: HashMap<SocketAddr, String>,
        ) -> Result<impl PeerSender + PeerReceiver, Box<dyn Error>> {
            local_peer_with_port(addr, certs, idx, hostname_map)
        }

        pub(crate) fn local_peer_with_port(
            addr: &str, certs: &Vec<(CertificateDer<'static>, PrivateKey)>, idx: usize,
            hostname_map: HashMap<SocketAddr, String>,
        ) -> Result<impl PeerSender + PeerReceiver, Box<dyn Error>> {
            let addr: SocketAddr = addr.parse().unwrap();
            let (my_cert, my_key) = &certs[idx];
            let certs_only: Vec<_> = certs.iter().map(|p| p.0.clone()).collect();
            QuicPeer::with_single_cert_configs(addr, &certs_only, hostname_map, my_key, my_cert)
        }
    }
}
