// TODO Maybe move this module into its own library so there's no dependency on quinn

use crate::p2p::peer::{
    BroadcastResultHandle, Message, MessageWithSource, Peer, SendResultHandle, TaskError,
    UnknownPeerError,
};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::{error::Error, net::SocketAddr, sync::Arc};

use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot};

const QUINN_RECV_BOUND: usize = 64 * 1024;
const PEER_CHANNEL_BUFFER: usize = 64;

/// [`Peer`] implementation based on the QUIC protocol. Uses the `quinn` library.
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

#[async_trait]
impl Peer for QuicPeer {
    async fn connect(&self, remote_peer: SocketAddr, hostname: &str) -> Result<(), Box<dyn Error>> {
        let connection = self.endpoint.connect(remote_peer, hostname)?.await?;
        self.tx_sender.send(SenderProtocol::AddPeer { addr: remote_peer, connection }).await?;
        Ok(())
    }

    async fn send(
        &self, to: SocketAddr, data: Message,
    ) -> Result<SendResultHandle, Box<dyn Error>> {
        let (tx, rx) = oneshot::channel();
        self.tx_sender.send(SenderProtocol::Send { to, data, tx_result: tx }).await?;
        Ok(rx)
    }

    async fn broadcast(&self, data: Message) -> Result<BroadcastResultHandle, Box<dyn Error>> {
        let (tx, rx) = oneshot::channel();
        self.tx_sender.send(SenderProtocol::Broadcast { data, tx_result: tx }).await?;
        Ok(rx)
    }

    fn address(&self) -> SocketAddr {
        self.addr
    }
}

enum SenderProtocol {
    AddPeer { addr: SocketAddr, connection: quinn::Connection },
    Send { to: SocketAddr, data: Message, tx_result: oneshot::Sender<Result<(), TaskError>> },
    Broadcast { data: Message, tx_result: oneshot::Sender<Vec<TaskError>> },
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
            SenderProtocol::AddPeer { addr, connection: new_conn } => {
                if let Entry::Vacant(e) = self.connections.entry(addr) {
                    e.insert(new_conn);
                } else {
                    new_conn.close(quinn::VarInt::from_u32(1), b"Already established");
                }
            }
            SenderProtocol::Send { to, data, tx_result } => {
                let res = self.try_send(to, data).await;
                tx_result.send(res).ok();
            }
            SenderProtocol::Broadcast { data, tx_result } => {
                let mut errors = vec![];
                for to in self.connections.keys() {
                    if let Err(e) = self.try_send(*to, data.clone()).await {
                        errors.push(e);
                    }
                }
                tx_result.send(errors).ok();
            }
        }
    }

    async fn try_send(&self, to: SocketAddr, msg: Message) -> Result<(), TaskError> {
        if let Some(conn) = self.connections.get(&to) {
            let mut stream = conn.open_uni().await?;
            stream.write_all(&msg).await?;
            stream.finish()?;
            Ok(())
        } else {
            Err(Box::new(UnknownPeerError(to)))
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
