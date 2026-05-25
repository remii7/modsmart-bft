// TODO Maybe move this module into its own library so there's no dependency on quinn

use crate::p2p::peer::{
    BroadcastResultHandle, ForwardedMessage, Message, Peer, SendResultHandle, TaskError,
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
    to_sender: mpsc::Sender<SenderProtocol>,
}

impl QuicPeer {
    /// Creates a new [`QuicPeer`] instance whose endpoint will be bound to `bind_addr`.
    ///
    /// Two async tasks will be spawned: a receiver task that listens for incoming connections
    /// and routes received messages to `to_handle`, and a sender task for transmitting messages
    /// to other peers.
    ///
    /// # Errors
    ///
    /// This function will return an error if the [`quinn::Endpoint`] configuration fails.
    pub fn new(
        bind_addr: SocketAddr, server_config: quinn::ServerConfig,
        client_config: quinn::ClientConfig, to_handle: mpsc::Sender<ForwardedMessage>,
    ) -> Result<Self, Box<dyn Error>> {
        let mut endpoint = quinn::Endpoint::server(server_config, bind_addr)?;
        endpoint.set_default_client_config(client_config);
        let endpoint = Arc::new(endpoint);
        let (tx_out, rx_out) = mpsc::channel(PEER_CHANNEL_BUFFER);

        tokio::spawn(run_sender_actor(SenderActor::new(rx_out)));
        tokio::spawn(run_receiver_actor(to_handle, endpoint.clone()));
        Ok(QuicPeer { addr: bind_addr, endpoint, to_sender: tx_out })
    }
}

#[async_trait]
impl Peer for QuicPeer {
    async fn connect(&self, remote_peer: SocketAddr, hostname: &str) -> Result<(), Box<dyn Error>> {
        let connection = self.endpoint.connect(remote_peer, hostname)?.await?;
        self.to_sender.send(SenderProtocol::AddPeer { addr: remote_peer, connection }).await?;
        Ok(())
    }

    async fn send(
        &self, to: SocketAddr, data: Message,
    ) -> Result<SendResultHandle, Box<dyn Error>> {
        let (tx, rx) = oneshot::channel();
        self.to_sender.send(SenderProtocol::Send { to, data, result: tx }).await?;
        Ok(rx)
    }

    async fn broadcast(&self, data: Message) -> Result<BroadcastResultHandle, Box<dyn Error>> {
        let (tx, rx) = oneshot::channel();
        self.to_sender.send(SenderProtocol::Broadcast { data, result: tx }).await?;
        Ok(rx)
    }

    fn address(&self) -> SocketAddr {
        self.addr
    }
}

enum SenderProtocol {
    AddPeer { addr: SocketAddr, connection: quinn::Connection },
    Send { to: SocketAddr, data: Message, result: oneshot::Sender<Result<(), TaskError>> },
    Broadcast { data: Message, result: oneshot::Sender<Vec<TaskError>> },
}

struct SenderActor {
    connections: HashMap<SocketAddr, quinn::Connection>,
    from_handle: mpsc::Receiver<SenderProtocol>,
}

impl SenderActor {
    fn new(from_handle: mpsc::Receiver<SenderProtocol>) -> Self {
        SenderActor { from_handle, connections: HashMap::new() }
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
            SenderProtocol::Send { to, data, result } => {
                let res = self.send(to, data).await;
                result.send(res).ok();
            }
            SenderProtocol::Broadcast { data, result } => {
                let mut errors = vec![];
                for to in self.connections.keys() {
                    if let Err(e) = self.send(*to, data.clone()).await {
                        errors.push(e);
                    }
                }
                result.send(errors).ok();
            }
        }
    }

    async fn send(&self, to: SocketAddr, msg: Message) -> Result<(), TaskError> {
        if let Some(conn) = self.connections.get(&to) {
            let mut send = conn.open_uni().await?;
            send.write_all(&msg).await?;
            send.finish()?;
            Ok(())
        } else {
            Err(Box::new(UnknownPeerError(to)))
        }
    }
}

async fn run_sender_actor(mut actor: SenderActor) {
    while let Some(msg) = actor.from_handle.recv().await {
        actor.handle_message(msg).await;
    }
}

async fn run_receiver_actor(
    to_handle: mpsc::Sender<ForwardedMessage>, endpoint: Arc<quinn::Endpoint>,
) -> Result<(), TaskError> {
    let mut known_peers = HashSet::<SocketAddr>::new();
    let (tx_remove, mut rx_remove) = mpsc::channel::<SocketAddr>(PEER_CHANNEL_BUFFER);

    loop {
        tokio::select! {
            Some(addr) = rx_remove.recv() => {
                known_peers.remove(&addr);
            }
            Some(incoming) = endpoint.accept() => {
                let Ok(connection) = incoming.await.inspect_err(|e| log::error!("{e}")) else {
                    continue;
                };
                if !known_peers.insert(connection.remote_address()) {
                    connection.close(quinn::VarInt::from_u32(1), b"Already established");
                    continue;
                }
                let to_handle = to_handle.clone();
                let tx_remove_ = tx_remove.clone();
                tokio::spawn(async move {
                    let addr = connection.remote_address();
                    let _: Result<(), TaskError> = async move {
                        while let Ok(mut recv) = connection.accept_uni().await {
                            let data = recv.read_to_end(QUINN_RECV_BOUND).await?;
                            to_handle.send(ForwardedMessage {
                                data,
                                source: connection.remote_address()
                            }).await?;
                        }
                        Ok(())
                    }.await;
                    let _ = tx_remove_.send(addr).await;
                });
            }
            else => break,
        }
    }
    Ok(())
}
