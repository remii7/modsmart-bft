mod auth;

use crate::{
    common::DynError,
    keyring::Keyring,
    peer::{
        BroadcastResultHandle, Message, PeerError, PeerReceiver, PeerSender, SendResultHandle,
        config::PeerConfig,
        tcp::auth::{Authenticator, StandardAuth},
    },
};

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc::{self},
};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

/// Connection between two TCP peers where frames are length-delimited.
struct Connection {
    stream: Framed<TcpStream, LengthDelimitedCodec>,
}

impl Connection {
    /// Attempts connecting to the given address.
    ///
    /// # Errors
    ///
    /// Will return an error if connection fails or times out.
    async fn try_establish(addr: SocketAddr, timeout: Duration) -> Result<Self, DynError> {
        let stream = tokio::time::timeout(timeout, TcpStream::connect(addr)).await??;
        Ok(Self::from(stream))
    }

    /// Sends the given message to the other peer.
    ///
    /// # Errors
    ///
    /// Will relay any errors from [`SinkExt::send`].
    async fn send(&mut self, bytes: Bytes) -> Result<(), DynError> {
        self.stream.send(bytes).await.map_err(DynError::from)
    }

    /// Waits for a message from the other peer.
    ///
    /// # Errors
    ///
    /// Will relay any errors from [`StreamExt::next`].
    async fn receive(&mut self) -> Option<Result<BytesMut, DynError>> {
        self.stream.next().await.map(|r| r.map_err(DynError::from))
    }
}

impl From<TcpStream> for Connection {
    /// Wraps the given `TcpStream` in a `Connection`.
    fn from(stream: TcpStream) -> Self {
        Self { stream: Framed::new(stream, LengthDelimitedCodec::new()) }
    }
}

/// [`PeerSender`] implementation that uses a user-defined authentication model and is based on
/// TCP sockets.
#[derive(Clone)]
pub struct TcpSender {
    tx_sender: mpsc::UnboundedSender<SenderProtocol>,
}

/// [`PeerReceiver`] implementation that routes incoming messages through an mpsc channel.
pub struct TcpReceiver {
    rx_handle: mpsc::Receiver<Message>,
}

/// Combines [`TcpSender`] and [`TcpReceiver`].
pub struct TcpPeer {
    sender: TcpSender,
    receiver: TcpReceiver,
}

impl TcpPeer {
    /// Creates a new [`TcpPeer`] instance. With the given config, it will bind a listening socket
    /// to `bind_addr` and use [`Keyring`] to authenticate inbound and outbound messages.
    ///
    /// Needs to be called from inside a Tokio runtime.
    ///
    /// Two async tasks will be spawned: a receiver task that listens for incoming connections
    /// and routes received messages to [`PeerReceiver::recv`], and a sender task for transmitting
    /// messages to other peers. Both sender and receiver will spawn a new task for each new
    /// connection.
    ///
    /// # Errors
    ///
    /// This function will return an error if the socket configuration fails.
    pub fn new<K: Keyring>(config: &PeerConfig<K>) -> Result<Self, DynError> {
        let auth = StandardAuth::new(config.ring.clone());
        Self::with_auth(auth, config)
    }

    fn with_auth<A: Authenticator, K: Keyring>(
        auth: A, config: &PeerConfig<K>,
    ) -> Result<Self, DynError> {
        let (tx_handle, rx_handle) = mpsc::channel(config.recv_channel_size);
        let (tx_sender, rx_sender) = mpsc::unbounded_channel();
        let auth = Arc::new(auth);

        // From the TcpListener::from_std example.
        let std_listener = std::net::TcpListener::bind(config.bind_addr)?;
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        let auth_ = auth.clone();
        tokio::spawn(async move {
            ReceiverActor::new().run(listener, tx_handle, auth_).await;
        });

        let cfg = config.clone();
        tokio::spawn(async move {
            SenderActor::new().run(rx_sender, cfg, auth).await;
        });

        Ok(TcpPeer { sender: TcpSender { tx_sender }, receiver: TcpReceiver { rx_handle } })
    }
}

impl From<TcpPeer> for (TcpSender, TcpReceiver) {
    fn from(value: TcpPeer) -> Self {
        (value.sender, value.receiver)
    }
}

impl PeerReceiver for TcpPeer {
    #[inline]
    async fn recv(&mut self) -> Option<Message> {
        self.receiver.recv().await
    }
}

impl PeerSender for TcpPeer {
    #[inline]
    fn send(&self, to: SocketAddr, data: Bytes) -> SendResultHandle {
        self.sender.send(to, data)
    }

    #[inline]
    fn broadcast(&self, peers: &[SocketAddr], data: Bytes) -> BroadcastResultHandle {
        self.sender.broadcast(peers, data)
    }
}

impl PeerReceiver for TcpReceiver {
    async fn recv(&mut self) -> Option<Message> {
        self.rx_handle.recv().await
    }
}

impl PeerSender for TcpSender {
    fn send(&self, address: SocketAddr, data: Bytes) -> SendResultHandle {
        let (tx_send_result, mut rx_send_result) = mpsc::unbounded_channel();
        let send_command_result = self
            .tx_sender
            .send(SenderProtocol::Send { address, data, tx_result: tx_send_result })
            .inspect_err(|e| log::error!("{e}"))
            .map_err(DynError::from);

        tokio::spawn(async move {
            send_command_result?;
            match rx_send_result.recv().await {
                Some(res) => res,
                None => Err("Channel closed (bug?)".into()),
            }
        })
    }

    fn broadcast(&self, peers: &[SocketAddr], data: Bytes) -> BroadcastResultHandle {
        let mut results = Vec::with_capacity(peers.len());
        for to in peers {
            results.push(self.send(*to, data.clone()));
        }
        results
    }
}

enum SenderProtocol {
    Send {
        address: SocketAddr,
        data: Bytes,
        tx_result: mpsc::UnboundedSender<Result<(), DynError>>,
    },
}

struct SenderActor {}

impl SenderActor {
    fn new() -> Self {
        SenderActor {}
    }

    async fn run<A: Authenticator, K: Keyring>(
        &mut self, mut rx_handle: mpsc::UnboundedReceiver<SenderProtocol>, cfg: PeerConfig<K>,
        auth: Arc<A>,
    ) {
        let mut connections = HashMap::new();
        while let Some(msg) = rx_handle.recv().await {
            match msg {
                SenderProtocol::Send { address, data, tx_result } => {
                    if !cfg.ring.is_trusted(address) {
                        let _ = tx_result.send(Err(PeerError::UnknownPeer(address).into()));
                        continue;
                    }
                    let tx_conn = connections.entry(address).or_insert_with(|| {
                        let (tx, rx) = mpsc::unbounded_channel();
                        tokio::spawn(on_outbound_connection(rx, cfg.clone(), auth.clone()));
                        tx
                    });
                    let _ = tx_conn.send(SenderProtocol::Send { address, data, tx_result });
                }
            }
        }
    }
}

async fn on_outbound_connection<A: Authenticator, K: Keyring>(
    mut rx: mpsc::UnboundedReceiver<SenderProtocol>, cfg: PeerConfig<K>, auth: Arc<A>,
) {
    let mut conn: Option<Connection> = None;
    let mut unsent = Vec::<SenderProtocol>::with_capacity(cfg.send_channel_size_per_peer);
    let mut try_send = async |unsent: &[SenderProtocol]| -> usize {
        let mut sent_count = 0;

        for msg in unsent {
            let SenderProtocol::Send { address, data, tx_result } = msg;

            if conn.is_none() {
                conn = Connection::try_establish(*address, cfg.connection_timeout).await.ok();
            }
            let send_result = match &mut conn {
                None => Err(PeerError::ConnectionFailed(*address).into()),
                Some(c) => {
                    c.send(data.clone()).await.map_err(|_| PeerError::Undelivered(*address).into())
                }
            };

            let is_ok = send_result.is_ok();
            let _ = tx_result.send(send_result);
            if is_ok {
                sent_count += 1;
            } else {
                conn = None;
                break;
            }
        }
        sent_count
    };

    loop {
        let sent_count = tokio::select! {
            Some(msg) = rx.recv() => {
                let SenderProtocol::Send { address, data, tx_result } = msg;
                let data = match auth.sign(data) {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = tx_result.send(Err(e.into()));
                        break;
                    }
                };
                if unsent.len() < cfg.send_channel_size_per_peer {
                    unsent.push(SenderProtocol::Send { address, data, tx_result });
                } else {
                    log::warn!("Send buffer to {address} is full: new messages will be dropped.");
                }
                try_send(&unsent).await
            },
            () = tokio::time::sleep(cfg.retry_interval) => try_send(&unsent).await,
        };

        unsent.drain(..sent_count);
    }
}

struct ReceiverActor {}

impl ReceiverActor {
    fn new() -> Self {
        ReceiverActor {}
    }

    async fn run<A: Authenticator>(
        &mut self, listener: TcpListener, tx_handle: mpsc::Sender<Message>, auth: Arc<A>,
    ) {
        loop {
            if let Ok((stream, addr)) = listener.accept().await {
                log::debug!("Connection attempt from {addr}");
                let tx_handle = tx_handle.clone();
                tokio::spawn(on_inbound_connection(
                    Connection::from(stream),
                    addr,
                    tx_handle,
                    auth.clone(),
                ));
            }
        }
    }
}

async fn on_inbound_connection<A: Authenticator>(
    mut connection: Connection, from: SocketAddr, tx_handle: mpsc::Sender<Message>, auth: Arc<A>,
) {
    let _: Result<(), DynError> = async move {
        while let Some(recv) = connection.receive().await {
            let data = match recv {
                Ok(data) => data.freeze(),
                Err(e) => {
                    log::warn!("Failed to receive data from {from}: {e}");
                    continue;
                }
            };
            match auth.verify(data) {
                Ok((data, source)) => {
                    let () =
                        tx_handle.send(Message { data, source }).await.map_err(DynError::from)?;
                }
                Err(e) => return Err(DynError::from(e)),
            }
        }
        Ok(())
    }
    .await
    .inspect_err(|e| log::info!("{e}"));
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::Arc, time::Duration};

    use tokio::time::timeout;
    use tokio_util::bytes::Bytes;

    use crate::peer::{PeerReceiver, PeerSender, config::PeerConfig, tcp::tests::helpers::*};

    const TEST_STRING: &str = "test";

    #[tokio::test]
    async fn constructor_fails_if_socket_cannot_be_bound_to_given_address() {
        let ip: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let _ = make_peer(ip, mock_auth(TrustsPeers::Yes));
        assert!(make_peer(ip, mock_auth(TrustsPeers::Yes)).is_err());
    }

    #[tokio::test]
    async fn send_fails_if_peer_is_trusted_but_unavailable() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);
        let peer1 = make_peer(ips[0], mock_auth(TrustsPeers::Yes)).unwrap();
        let res = peer1.send(ips[1], Bytes::from(TEST_STRING));
        assert!(res.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn send_fails_if_peer_is_live_but_untrusted() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);
        let peer1 = make_peer(ips[0], mock_auth(TrustsPeers::No)).unwrap();
        let _peer2 = make_peer(ips[1], mock_auth(TrustsPeers::No)).unwrap();

        let res = peer1.send(ips[1], Bytes::from(TEST_STRING));
        assert!(res.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn send_succeeds_if_peer_is_live_and_trusted() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);
        let peer1 = make_peer(ips[0], mock_auth(TrustsPeers::Yes)).unwrap();
        let mut peer2 = make_peer(ips[1], mock_auth(TrustsPeers::Yes)).unwrap();

        tokio::task::yield_now().await;
        peer1.send(ips[1], Bytes::from(TEST_STRING));
        let res = match timeout(Duration::from_millis(250), peer2.recv()).await {
            Ok(r) => String::from_utf8(r.unwrap().data.to_vec()).unwrap(),
            Err(e) => panic!("{e}"),
        };
        assert_eq!(res, TEST_STRING);
    }

    #[tokio::test]
    async fn send_succeeds_after_retrying_if_peer_eventually_connects() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);
        let (mut rings, mut auths): (Vec<_>, Vec<_>) =
            ips.iter().map(|_| mock_auth(TrustsPeers::Yes)).unzip();
        let configs: Vec<_> = ips
            .iter()
            .map(|addr| {
                PeerConfig::builder()
                    .keyring(Arc::new(rings.swap_remove(0)))
                    .bind_addr(*addr)
                    .retry_interval(Duration::from_millis(10))
                    .send_channel_size_per_peer(1)
                    .build()
                    .unwrap()
            })
            .collect();

        let peer1 = make_peer_with_config(&configs[0], auths.swap_remove(0)).unwrap();
        peer1.send(ips[1], Bytes::from(TEST_STRING));
        tokio::time::sleep(Duration::from_millis(500)).await;

        let mut peer2 = make_peer_with_config(&configs[1], auths.swap_remove(0)).unwrap();
        let res = match timeout(Duration::from_millis(100), peer2.recv()).await {
            Ok(r) => String::from_utf8(r.unwrap().data.to_vec()).unwrap(),
            Err(e) => panic!("{e}"),
        };
        assert_eq!(res, TEST_STRING);
        assert!(
            timeout(Duration::from_millis(100), peer2.recv()).await.is_err(),
            "Should not have received the same message again"
        );
    }

    #[tokio::test]
    async fn send_buffer_drops_new_messages_if_full() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);
        let (mut rings, mut auths): (Vec<_>, Vec<_>) =
            ips.iter().map(|_| mock_auth(TrustsPeers::Yes)).unzip();
        let configs: Vec<_> = ips
            .iter()
            .map(|addr| {
                PeerConfig::builder()
                    .keyring(Arc::new(rings.swap_remove(0)))
                    .bind_addr(*addr)
                    .retry_interval(Duration::from_millis(10))
                    .send_channel_size_per_peer(1)
                    .build()
                    .unwrap()
            })
            .collect();

        let peer1 = make_peer_with_config(&configs[0], auths.swap_remove(0)).unwrap();
        peer1.send(ips[1], Bytes::from(TEST_STRING));
        peer1.send(ips[1], Bytes::from(TEST_STRING));
        tokio::time::sleep(Duration::from_millis(500)).await;

        let mut peer2 = make_peer_with_config(&configs[1], auths.swap_remove(0)).unwrap();
        let res = match timeout(Duration::from_millis(100), peer2.recv()).await {
            Ok(r) => String::from_utf8(r.unwrap().data.to_vec()).unwrap(),
            Err(e) => panic!("{e}"),
        };
        assert_eq!(res, TEST_STRING);
        assert!(
            timeout(Duration::from_millis(100), peer2.recv()).await.is_err(),
            "Should not have received a second message"
        );
    }

    #[tokio::test]
    async fn broadcast_fails_if_peers_are_trusted_but_unavailable() {
        let my_ip = "127.0.0.1:5000";
        let others = ips(&["127.0.0.1:5001", "127.0.0.1:6000"]);
        let peer1 = make_peer(my_ip.parse().unwrap(), mock_auth(TrustsPeers::Yes)).unwrap();
        let results = peer1.broadcast(&others, Bytes::from(TEST_STRING));
        for r in results {
            assert!(r.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_fails_if_peers_are_live_but_untrusted() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);
        let peer1 = make_peer(ips[0], mock_auth(TrustsPeers::No)).unwrap();
        let _peer2 = make_peer(ips[1], mock_auth(TrustsPeers::No)).unwrap();

        let results = peer1.broadcast(&ips, Bytes::from(TEST_STRING));
        for r in results {
            assert!(r.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_succeeds_if_peers_are_live_and_trusted() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);
        let peer1 = make_peer(ips[0], mock_auth(TrustsPeers::Yes)).unwrap();
        let peer2 = make_peer(ips[1], mock_auth(TrustsPeers::Yes)).unwrap();

        tokio::task::yield_now().await;
        let results = peer1.broadcast(&ips, Bytes::from(TEST_STRING));
        for r in results {
            assert!(r.await.unwrap().is_ok());
        }
        for mut p in [peer1, peer2] {
            let res = match timeout(Duration::from_millis(250), p.recv()).await {
                Ok(r) => String::from_utf8(r.unwrap().data.to_vec()).unwrap(),
                Err(e) => panic!("{e}"),
            };
            assert_eq!(res, TEST_STRING);
        }
    }

    #[tokio::test]
    async fn recv_waits_indefinitely_if_there_are_no_messages_to_receive() {
        let ip = "127.0.0.1:5000";
        let mut peer1 = make_peer(ip.parse().unwrap(), mock_auth(TrustsPeers::No)).unwrap();
        assert!(timeout(Duration::from_millis(250), peer1.recv()).await.is_err());
    }

    mod helpers {
        use std::{
            net::{IpAddr, Ipv4Addr, SocketAddr},
            sync::Arc,
        };

        use crate::{
            common::DynError,
            crypto::keygen::{derive_private_public_keys, generate_key_pair},
            keyring::{Keyring, MockKeyring},
            peer::{
                PeerReceiver, PeerSender,
                config::PeerConfig,
                tcp::{
                    TcpPeer,
                    auth::{Authenticator, MockAuthenticator},
                },
            },
        };

        pub(crate) fn ips(addrs: &[&str]) -> Vec<SocketAddr> {
            addrs.iter().map(|addr| addr.parse().unwrap()).collect()
        }

        #[derive(Clone, Copy)]
        pub(crate) enum TrustsPeers {
            No,
            Yes,
        }

        pub(crate) fn mock_auth(trust: TrustsPeers) -> (MockKeyring, MockAuthenticator) {
            const MOCK_SOURCE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4000);
            let mut ring = MockKeyring::new();
            let mut auth = MockAuthenticator::new();
            let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
            ring.expect_private_key().return_const(private_key);
            ring.expect_public_key().return_const(public_key);
            match trust {
                TrustsPeers::No => {
                    ring.expect_is_trusted().return_const(false);
                }
                TrustsPeers::Yes => {
                    ring.expect_is_trusted().return_const(true);
                    auth.expect_sign().returning(Ok);
                    auth.expect_verify().returning(|msg| Ok((msg, MOCK_SOURCE)));
                }
            }
            (ring, auth)
        }

        pub(crate) fn make_peer(
            addr: SocketAddr, keyring_and_auth: (impl Keyring, impl Authenticator),
        ) -> Result<impl PeerSender + PeerReceiver, DynError> {
            init_logger();
            let (ring, auth) = keyring_and_auth;
            TcpPeer::with_auth(
                auth,
                &PeerConfig::builder().bind_addr(addr).keyring(Arc::new(ring)).build().unwrap(),
            )
        }

        pub(crate) fn make_peer_with_config(
            config: &PeerConfig<impl Keyring>, auth: impl Authenticator,
        ) -> Result<impl PeerSender + PeerReceiver, DynError> {
            init_logger();
            TcpPeer::with_auth(auth, config)
        }

        fn init_logger() {
            let _ =
                env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();
        }
    }
}
