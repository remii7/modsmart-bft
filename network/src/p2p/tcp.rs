use crate::{
    common::DynError,
    crypto::auth::Authenticator,
    p2p::peer::{
        BroadcastResultHandle, Message, PeerError, PeerReceiver, PeerSender, SendResultHandle,
    },
};

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{
        mpsc::{self},
        oneshot,
    },
};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const PEER_CHANNEL_BUFFER: usize = 64;
const CONNECTION_TIMEOUT: Duration = Duration::from_millis(500);

/// Connection between two TCP peers.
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
    /// Creates a `Connection` by wrapping the given `TcpStream` in a [`Framed`] value.
    fn from(stream: TcpStream) -> Self {
        Self { stream: Framed::new(stream, LengthDelimitedCodec::new()) }
    }
}

/// [`PeerSender`] implementation that uses a user-defined authentication model and is based on
/// TCP sockets.
#[derive(Clone)]
pub struct TcpSender<A: Authenticator> {
    auth: Arc<A>,
    tx_sender: mpsc::Sender<SenderProtocol>,
}

/// [`PeerReceiver`] implementation that routes incoming messages through an mpsc channel.
pub struct TcpReceiver {
    rx_handle: mpsc::Receiver<Message>,
}

/// Combines [`TcpSender`] and [`TcpReceiver`].
pub struct TcpPeer<A: Authenticator> {
    sender: TcpSender<A>,
    receiver: TcpReceiver,
}

impl<A: Authenticator> TcpPeer<A> {
    /// Creates a new [`TcpPeer`] instance whose listening socket will be bound to `bind_addr`. It
    /// will use the given [`Authenticator`] to validate incoming and outgoing connections.
    /// Needs to be called inside a Tokio runtime.
    ///
    /// Two async tasks will be spawned: a receiver task that listens for incoming connections
    /// and routes received messages to `to_handle`, and a sender task for transmitting messages
    /// to other peers. Both sender and receiver will spawn a new task for each new connection.
    ///
    /// # Errors
    ///
    /// This function will return an error if the socket configuration fails.
    pub fn new(bind_addr: SocketAddr, auth_model: Arc<A>) -> Result<Self, DynError> {
        let (tx_handle, rx_handle) = mpsc::channel(PEER_CHANNEL_BUFFER);
        let (tx_sender, rx_sender) = mpsc::channel(PEER_CHANNEL_BUFFER);

        // From the TcpListener::from_std example.
        let std_listener = std::net::TcpListener::bind(bind_addr)?;
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        let auth = auth_model.clone();
        tokio::spawn(async move {
            ReceiverActor::new().run(listener, auth, tx_handle).await;
        });

        tokio::spawn(async move {
            SenderActor::new(rx_sender).run().await;
        });

        Ok(TcpPeer {
            sender: TcpSender { tx_sender, auth: auth_model },
            receiver: TcpReceiver { rx_handle },
        })
    }
}

impl<A: Authenticator> From<TcpPeer<A>> for (TcpSender<A>, TcpReceiver) {
    fn from(value: TcpPeer<A>) -> Self {
        (value.sender, value.receiver)
    }
}

impl<A: Authenticator> PeerReceiver for TcpPeer<A> {
    #[inline]
    fn rx(&mut self) -> &mut mpsc::Receiver<Message> {
        self.receiver.rx()
    }
}

impl<A: Authenticator> PeerSender for TcpPeer<A> {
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
    fn rx(&mut self) -> &mut mpsc::Receiver<Message> {
        &mut self.rx_handle
    }
}

impl<A: Authenticator> PeerSender for TcpSender<A> {
    fn send(&self, address: SocketAddr, data: Bytes) -> SendResultHandle {
        let (tx_send_result, rx_send_result) = oneshot::channel();
        let signing_result: Result<(), DynError> = {
            if self.auth.is_trusted(address) {
                match self.auth.sign_message(data) {
                    Err(e) => Err(e.into()),
                    Ok(data) => self
                        .tx_sender
                        .try_send(SenderProtocol::Send { address, data, tx_result: tx_send_result })
                        .map_err(DynError::from),
                }
            } else {
                Err(PeerError::UnknownPeer(address).into())
            }
        };

        tokio::spawn(async move {
            signing_result?;
            rx_send_result.await?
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
    Send { address: SocketAddr, data: Bytes, tx_result: oneshot::Sender<Result<(), DynError>> },
}

struct SenderActor {
    connections: HashMap<SocketAddr, mpsc::UnboundedSender<SenderProtocol>>,
    rx_handle: mpsc::Receiver<SenderProtocol>,
}

impl SenderActor {
    fn new(rx_handle: mpsc::Receiver<SenderProtocol>) -> Self {
        SenderActor { rx_handle, connections: HashMap::new() }
    }

    async fn run(&mut self) {
        while let Some(msg) = self.rx_handle.recv().await {
            self.handle_message(msg);
        }
    }

    #[inline]
    fn handle_message(&mut self, msg: SenderProtocol) {
        match msg {
            SenderProtocol::Send { address, .. } => {
                let tx_conn = self.connections.entry(address).or_insert_with(|| {
                    let (tx, rx) = mpsc::unbounded_channel();
                    tokio::spawn(on_outbound_connection(rx));
                    tx
                });
                let _ = tx_conn.send(msg);
            }
        }
    }
}

async fn on_outbound_connection(mut rx: mpsc::UnboundedReceiver<SenderProtocol>) {
    let mut conn: Option<Connection> = None;
    while let Some(msg) = rx.recv().await {
        match msg {
            SenderProtocol::Send { address, data, tx_result } => {
                if conn.is_none() {
                    conn = Connection::try_establish(address, CONNECTION_TIMEOUT).await.ok();
                }
                let send_result = match &mut conn {
                    None => Err(PeerError::ConnectionFailed(address).into()),
                    Some(c) => c.send(data).await.inspect_err(|_| conn = None),
                };
                let _ = tx_result.send(send_result);
            }
        }
    }
}

struct ReceiverActor {}

impl ReceiverActor {
    fn new() -> Self {
        ReceiverActor {}
    }

    async fn run<A: Authenticator>(
        &mut self, listener: TcpListener, auth: Arc<A>, tx_handle: mpsc::Sender<Message>,
    ) {
        loop {
            if let Ok((stream, addr)) = listener.accept().await {
                log::debug!("Connection attempt from {addr}");
                let tx_handle = tx_handle.clone();
                let auth = auth.clone();
                tokio::spawn(on_inbound_connection(
                    Connection::from(stream),
                    addr,
                    tx_handle,
                    auth,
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
            match auth.verify_message(data) {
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
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use tokio::time::timeout;
    use tokio_util::bytes::Bytes;

    use crate::{
        crypto::auth::MockAuthenticator,
        p2p::{
            peer::{PeerReceiver, PeerSender},
            tcp::tests::helpers::*,
        },
    };

    const TEST_STRING: &str = "test";
    const MOCK_SOURCE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4000);

    #[tokio::test]
    async fn constructor_fails_if_socket_cannot_be_bound_to_given_address() {
        let ip: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let _ = make_peer(ip, MockAuthenticator::new());
        assert!(make_peer(ip, MockAuthenticator::new()).is_err());
    }

    #[tokio::test]
    async fn send_fails_if_peer_is_trusted_but_unavailable() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);
        let mut auth = MockAuthenticator::new();
        auth.expect_is_trusted().return_const(true);
        auth.expect_sign_message().returning(Ok);
        auth.expect_verify_message().never();

        let peer1 = make_peer(ips[0], auth).unwrap();
        let res = peer1.send(ips[1], Bytes::from(TEST_STRING));
        assert!(res.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn send_fails_if_peer_is_live_but_untrusted() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);

        let mut auths: Vec<_> = (0..ips.len())
            .map(|_| {
                let mut auth = MockAuthenticator::new();
                auth.expect_is_trusted().return_const(false);
                auth.expect_sign_message().never();
                auth.expect_verify_message().never();
                auth
            })
            .collect();

        let peer1 = make_peer(ips[0], auths.swap_remove(0)).unwrap();
        let _ = make_peer(ips[1], auths.swap_remove(0)).unwrap();

        let res = peer1.send(ips[1], Bytes::from(TEST_STRING));
        assert!(res.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn send_succeeds_if_peer_is_live_and_trusted() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);

        let mut auths: Vec<_> = (0..ips.len())
            .map(|_| {
                let mut auth = MockAuthenticator::new();
                auth.expect_is_trusted().return_const(true);
                auth.expect_sign_message().returning(Ok);
                auth.expect_verify_message().returning(|msg| Ok((msg, MOCK_SOURCE)));
                auth
            })
            .collect();

        let peer1 = make_peer(ips[0], auths.swap_remove(0)).unwrap();
        let mut peer2 = make_peer(ips[1], auths.swap_remove(0)).unwrap();

        tokio::task::yield_now().await;
        peer1.send(ips[1], Bytes::from(TEST_STRING));
        let res = match timeout(Duration::from_millis(250), peer2.rx().recv()).await {
            Ok(r) => String::from_utf8(r.unwrap().data.to_vec()).unwrap(),
            Err(e) => panic!("{e}"),
        };
        assert_eq!(res, TEST_STRING);
    }

    #[tokio::test]
    async fn broadcast_fails_if_peers_are_trusted_but_unavailable() {
        let my_ip = "127.0.0.1:5000";
        let others = ips(&["127.0.0.1:5001", "127.0.0.1:6000"]);
        let mut auth = MockAuthenticator::new();
        auth.expect_is_trusted().return_const(true);
        auth.expect_sign_message().returning(Ok);
        auth.expect_verify_message().never();

        let peer1 = make_peer(my_ip.parse().unwrap(), auth).unwrap();
        let results = peer1.broadcast(&others, Bytes::from(TEST_STRING));
        for r in results {
            assert!(r.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_fails_if_peers_are_live_but_untrusted() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);
        let mut auths: Vec<_> = (0..ips.len())
            .map(|_| {
                let mut auth = MockAuthenticator::new();
                auth.expect_is_trusted().return_const(false);
                auth.expect_sign_message().never();
                auth.expect_verify_message().never();
                auth
            })
            .collect();

        let peer1 = make_peer(ips[0], auths.swap_remove(0)).unwrap();
        let _ = make_peer(ips[1], auths.swap_remove(0)).unwrap();

        let results = peer1.broadcast(&ips, Bytes::from(TEST_STRING));
        for r in results {
            assert!(r.await.unwrap().is_err());
        }
    }

    #[tokio::test]
    async fn broadcast_succeeds_if_peers_are_live_and_trusted() {
        let ips = ips(&["127.0.0.1:5000", "127.0.0.1:5001"]);

        let mut auths: Vec<_> = (0..ips.len())
            .map(|_| {
                let mut auth = MockAuthenticator::new();
                auth.expect_is_trusted().return_const(true);
                auth.expect_sign_message().returning(Ok);
                auth.expect_verify_message().returning(|msg| Ok((msg, MOCK_SOURCE)));
                auth
            })
            .collect();

        let peer1 = make_peer(ips[0], auths.swap_remove(0)).unwrap();
        let peer2 = make_peer(ips[1], auths.swap_remove(0)).unwrap();

        tokio::task::yield_now().await;
        let results = peer1.broadcast(&ips, Bytes::from(TEST_STRING));
        for r in results {
            assert!(r.await.unwrap().is_ok());
        }
        for mut p in [peer1, peer2] {
            let res = match timeout(Duration::from_millis(250), p.rx().recv()).await {
                Ok(r) => String::from_utf8(r.unwrap().data.to_vec()).unwrap(),
                Err(e) => panic!("{e}"),
            };
            assert_eq!(res, TEST_STRING);
        }
    }

    #[tokio::test]
    async fn recv_waits_indefinitely_if_there_are_no_messages_to_receive() {
        let ip = "127.0.0.1:5000";
        let mut auth = MockAuthenticator::new();
        auth.expect_is_trusted().never();
        auth.expect_sign_message().never();
        auth.expect_verify_message().never();

        let mut peer1 = make_peer(ip.parse().unwrap(), auth).unwrap();
        assert!(timeout(Duration::from_millis(250), peer1.rx().recv()).await.is_err());
    }

    mod helpers {
        use std::{net::SocketAddr, sync::Arc};

        use crate::common::DynError;
        use crate::crypto::auth::Authenticator;

        use crate::p2p::{
            peer::{PeerReceiver, PeerSender},
            tcp::TcpPeer,
        };

        pub(crate) fn ips(addrs: &[&str]) -> Vec<SocketAddr> {
            addrs.iter().map(|addr| addr.parse().unwrap()).collect()
        }

        pub(crate) fn make_peer(
            addr: SocketAddr, auth: impl Authenticator,
        ) -> Result<impl PeerSender + PeerReceiver, DynError> {
            let _ =
                env_logger::builder().filter_level(log::LevelFilter::Info).is_test(true).try_init();
            TcpPeer::new(addr, Arc::new(auth))
        }
    }
}
