use modsmart::{
    common::{self, RegencyNumber},
    peer::{Message, PeerReceiver, PeerSender},
    replica::{
        config::ReplicaConfig,
        logs::{DecisionLog, RequestsById},
        message::Synchronization,
        vpconsensus::VPConsensus,
    },
    request::{Reply, Request},
    signing::Signed,
    state::CommandResult,
};
use network::{crypto::auth::Authenticator, trust::NodeId};
use serialization::{deserialize, serialize};

use bytes::{Bytes, BytesMut};
use rand::{
    Rng, RngExt,
    distr::{Distribution, StandardUniform},
    rngs::ThreadRng,
};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    time::Duration,
};
use tokio::time::{MissedTickBehavior, interval};

use serde::Serialize;

const BUFFER_SIZE: usize = 50;
const MESSAGE_FREQUENCY: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug)]
pub enum Behavior {
    Replay,
    ReplayAltered,
    Spam,
    RandomGarbage,
    ForgeStop,
    ForgeStopData,
    ForgeSync,
}

pub struct FaultyReplica<A, PS, PR, C>
where
    A: Authenticator,
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    id: NodeId,
    config: ReplicaConfig<A>,
    sender: PS,
    receiver: PR,
    captured_messages: VecDeque<Message>,
    captured_requests: VecDeque<Signed<Request>>,
    captured_logs: HashMap<NodeId, Signed<DecisionLog<C::Proof>>>,
    last_regency: RegencyNumber,
    rand: ThreadRng,
}

impl<A, PS, PR, C> FaultyReplica<A, PS, PR, C>
where
    A: Authenticator,
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    pub fn new(config: ReplicaConfig<A>, peer: (PS, PR)) -> Self {
        let id = config
            .auth
            .replicas()
            .id_by_public_key(&config.auth.private_key().public_key())
            .unwrap();
        let (sender, receiver) = peer;
        Self {
            id,
            config,
            sender,
            receiver,
            captured_messages: VecDeque::with_capacity(BUFFER_SIZE),
            captured_requests: VecDeque::with_capacity(BUFFER_SIZE),
            captured_logs: HashMap::new(),
            last_regency: 0,
            rand: rand::rng(),
        }
    }

    pub async fn listen(&mut self) {
        log::info!("r{}: now listening", self.id);

        let mut timer = interval(MESSAGE_FREQUENCY);
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                Some(msg) = self.receiver.recv() => self.on_message(msg),
                _ = timer.tick() => self.do_something_byzantine(),
            }
        }
    }

    fn on_message(&mut self, msg: Message) {
        if let Ok(req) = deserialize::<Signed<Request>>(&msg.data) {
            self.forge_reply(&req);
            log::info!("Captured request: {}", req.data());
            capture(&mut self.captured_requests, req);
            return;
        }

        let Some(id) = self.config.auth.replicas().id_by_addr(msg.source) else { return };
        if id == self.id {
            return;
        }

        if let Ok(sync) = deserialize::<Synchronization<C::Proof>>(&msg.data) {
            match sync {
                Synchronization::Stop(reg, _) => {
                    log::info!("Captured Stop from {id}");
                    self.last_regency = self.last_regency.max(reg);
                }
                Synchronization::StopData(reg, log) => {
                    log::info!("Captured StopData + log from {id}");
                    self.last_regency = self.last_regency.max(reg);
                    self.captured_logs.insert(id, log);
                }
                Synchronization::Sync(reg, logs) => {
                    log::info!("Captured Sync + logs from {id}");
                    self.last_regency = self.last_regency.max(reg);
                    self.captured_logs.extend(logs);
                }
            }
        }
        capture(&mut self.captured_messages, msg);
    }

    fn do_something_byzantine(&mut self) {
        match self.rand.random::<Behavior>() {
            Behavior::Replay => {
                if let Some(m) = self.random_captured_message() {
                    self.sender.broadcast(self.config.auth.replicas().addresses(), m.data);
                }
            }
            Behavior::ReplayAltered => {
                if let Some(m) = self.random_captured_message() {
                    let m = self.alter_message(m);
                    self.sender.broadcast(self.config.auth.replicas().addresses(), m.data);
                }
            }
            Behavior::Spam => {
                const COUNT: u32 = 25;
                if let Some(m) = self.random_captured_message() {
                    (0..COUNT).for_each(|_| {
                        let _ = self
                            .sender
                            .broadcast(self.config.auth.replicas().addresses(), m.data.clone());
                    });
                }
            }
            Behavior::RandomGarbage => {
                let mut msg = vec![0u8; self.rand.random_range(1..=256)];
                self.rand.fill(&mut msg[..]);
                self.sender.broadcast(self.config.auth.replicas().addresses(), Bytes::from(msg));
            }
            Behavior::ForgeStop => {
                let reg = self.get_regency();
                let requests = self.forge_requests();
                self.serialize_and_broadcast(&Synchronization::<C::Proof>::Stop(reg, requests));
            }
            Behavior::ForgeStopData => {
                let reg = self.get_regency();
                let Some(log) = self.forge_log() else { return };
                let Ok(msg) = serialize(&Synchronization::<C::Proof>::StopData(reg, log)) else {
                    return;
                };
                self.sender.send(self.leader_addr(reg), Bytes::from(msg));
            }
            Behavior::ForgeSync => {
                const RAND_ID_CHANCE: f64 = 0.3;
                const REMOVE_ENTRY_CHANCE: f64 = 0.3;

                let reg = self.get_regency();
                let mut logs = self.captured_logs.clone();
                if let Some(forged) = self.forge_log() {
                    let id = if self.rand.random_bool(RAND_ID_CHANCE) {
                        self.random_id()
                    } else {
                        self.id
                    };
                    logs.insert(id, forged);
                }
                if self.rand.random_bool(REMOVE_ENTRY_CHANCE)
                    && let Some(k) = logs.keys().next().copied()
                {
                    logs.remove(&k);
                }
                self.serialize_and_broadcast(&Synchronization::<C::Proof>::Sync(reg, logs));
            }
        }
    }

    fn forge_reply(&mut self, request: &Signed<Request>) {
        const ALTER_ID_CHANCE: f64 = 0.3;
        const ALTER_SEQ_CHANCE: f64 = 0.25;

        let client = request.data().client();
        let Some(client_addr) = self.config.auth.clients().addr_by_public_key(client) else {
            return;
        };
        let id = if self.rand.random_bool(ALTER_ID_CHANCE) { self.random_id() } else { self.id };
        let seq = request.data().sequence();
        let seq = if self.rand.random_bool(ALTER_SEQ_CHANCE) { seq.wrapping_add(1) } else { seq };

        if let Ok(reply) = serialize(&Reply::new(id, seq, CommandResult::default())) {
            self.sender.send(client_addr, Bytes::from(reply));
        }
    }

    fn get_regency(&mut self) -> RegencyNumber {
        let r = self.last_regency;
        match self.rand.random_range(..=3u32) {
            0 => r,
            1 => r + 1,
            2 => r.saturating_sub(1),
            _ => RegencyNumber::MAX,
        }
    }

    fn forge_requests(&mut self) -> RequestsById {
        const REQUESTS_COUNT: u32 = 4;
        const RE_SIGN_CHANCE: f64 = 0.3;

        let mut out = RequestsById::default();
        for _ in 0..self.rand.random_range(..REQUESTS_COUNT) {
            if self.captured_requests.is_empty() {
                break;
            }
            let req =
                &self.captured_requests[self.rand.random_range(..self.captured_requests.len())];
            let req = if self.rand.random_bool(RE_SIGN_CHANCE)
                && let Ok(r) =
                    Signed::with_signer(req.data().clone(), self.config.auth.private_key())
            {
                r
            } else {
                req.clone()
            };
            out.insert(*req.data().id(), req);
        }
        out
    }

    fn forge_log(&mut self) -> Option<Signed<DecisionLog<C::Proof>>> {
        let key = self.config.auth.private_key();
        if self.captured_logs.is_empty() {
            return Signed::with_signer(DecisionLog::default(), key).ok();
        }

        let n = self.captured_logs.len();
        let chosen_log =
            self.captured_logs.values().nth(self.rand.random_range(..n)).cloned().unwrap();
        match self.rand.random_range(..2u32) {
            0 => Signed::with_signer(chosen_log.data().clone(), key).ok(), // Re-sign log
            _ => Some(chosen_log),
        }
    }

    fn alter_message(&mut self, msg: Message) -> Message {
        const MAX_BYTES_TO_ALTER: u32 = 4;

        if msg.data.is_empty() {
            return msg;
        }

        let mut data = BytesMut::from(msg.data);
        match self.rand.random_range(..3u32) {
            0 => {
                for _ in 0..self.rand.random_range(1..=MAX_BYTES_TO_ALTER) {
                    let i = self.rand.random_range(..data.len());
                    data[i] ^= 1 << self.rand.random_range(..8u32);
                }
            }
            1 => data.truncate(self.rand.random_range(..data.len())),
            _ => data.extend((0..self.rand.random_range(1..=16)).map(|_| self.rand.random::<u8>())),
        }
        Message { data: data.freeze(), source: msg.source }
    }

    fn random_captured_message(&mut self) -> Option<Message> {
        if self.captured_messages.is_empty() {
            return None;
        }
        Some(self.captured_messages[self.rand.random_range(..self.captured_messages.len())].clone())
    }

    fn serialize_and_broadcast<T: Serialize>(&self, m: &T) {
        if let Ok(b) = serialize(m) {
            self.sender.broadcast(self.config.auth.replicas().addresses(), Bytes::from(b));
        }
    }

    fn replica_count(&self) -> usize {
        self.config.auth.replicas().len()
    }

    fn random_id(&mut self) -> NodeId {
        self.rand.random_range(..self.replica_count()) as NodeId
    }

    fn leader_addr(&self, reg: RegencyNumber) -> SocketAddr {
        self.config
            .auth
            .replicas()
            .addr_by_id(common::select_leader(reg, self.replica_count()))
            .unwrap()
    }
}

fn capture<T>(buffer: &mut VecDeque<T>, v: T) {
    if buffer.len() >= BUFFER_SIZE {
        buffer.pop_front();
    }
    buffer.push_back(v);
}

impl Distribution<Behavior> for StandardUniform {
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> Behavior {
        match rng.random_range(0..6) {
            0 => Behavior::Replay,
            1 => Behavior::ReplayAltered,
            2 => Behavior::Spam,
            3 => Behavior::RandomGarbage,
            4 => Behavior::ForgeStop,
            5 => Behavior::ForgeStopData,
            _ => Behavior::ForgeSync,
        }
    }
}
