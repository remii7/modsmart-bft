use modsmart::{
    common::RegencyNumber,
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
use network::trust::Trusted;
use serde_wrapper::{deserialize_no_log, serialize};

use bytes::Bytes;
use rand::{RngExt, rngs::ThreadRng};
use std::{
    collections::{HashMap, VecDeque},
    marker::PhantomData,
    time::Duration,
};
use tokio::time::interval;

const REPLAY_BUFFER_SIZE: usize = 50;
const REPLAY_FREQUENCY: Duration = Duration::from_secs(2);
const FORGE_FREQUENCY: Duration = Duration::from_secs(3);

pub struct FaultyReplica<PS, PR, C>
where
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    replicas: Trusted,
    clients: Trusted,
    config: ReplicaConfig,
    sender: PS,
    receiver: PR,
    to_be_replayed: VecDeque<Message>,
    last_regency: RegencyNumber,
    rand: ThreadRng,
    cons: PhantomData<C>,
}

impl<PS, PR, C> FaultyReplica<PS, PR, C>
where
    PS: PeerSender,
    PR: PeerReceiver,
    C: VPConsensus,
{
    pub fn new(replicas: Trusted, clients: Trusted, config: ReplicaConfig, peer: (PS, PR)) -> Self {
        let (sender, receiver) = peer;
        Self {
            replicas,
            clients,
            config,
            sender,
            receiver,
            to_be_replayed: VecDeque::with_capacity(REPLAY_BUFFER_SIZE),
            last_regency: 0,
            rand: rand::rng(),
            cons: PhantomData,
        }
    }

    pub async fn listen(&mut self) {
        log::info!("Now listening");

        let mut forge_timer = interval(FORGE_FREQUENCY);
        let mut replay_timer = interval(REPLAY_FREQUENCY);

        loop {
            tokio::select! {
                _ = forge_timer.tick() => self.forge_sync_message(),
                _ = replay_timer.tick() => self.replay_message(),
                Some(msg) = self.receiver.rx().recv() => {
                    if let Ok(request) = deserialize_no_log::<Signed<Request>>(&msg.data) {
                        self.forge_reply(request);
                        continue;
                    }
                    if let Some(id) = self.replicas.id_by_cert(&msg.source)
                        && id != self.config.id
                    {
                        self.store_last_regency_number(&msg);
                        self.store_for_replay(msg);
                    };
                },
            }
        }
    }

    fn store_for_replay(&mut self, msg: Message) {
        if self.to_be_replayed.len() >= REPLAY_BUFFER_SIZE {
            self.to_be_replayed.pop_front();
        }
        self.to_be_replayed.push_back(msg);
    }

    fn replay_message(&mut self) {
        if self.to_be_replayed.is_empty() {
            return;
        }
        let msg = self.to_be_replayed[self.rand.random_range(..self.to_be_replayed.len())].clone();
        log::info!("Replaying captured message");
        self.sender.broadcast(self.replicas.addresses(), Bytes::from(msg.data));
    }

    fn forge_sync_message(&mut self) {
        let message = match self.rand.random_range(..3u32) {
            0 => Synchronization::<C::Proof>::Stop(self.last_regency, RequestsById::default()),
            1 => {
                let declog = Signed::from_signer(DecisionLog::default(), &self.config.private_key);
                Synchronization::<C::Proof>::StopData(self.last_regency, declog.unwrap())
            }
            2 => Synchronization::<C::Proof>::Sync(self.last_regency, HashMap::default()),
            _ => unreachable!(),
        };
        if let Ok(msg) = serialize(&message) {
            log::info!("Forging synchronization message");
            self.sender.broadcast(self.replicas.addresses(), Bytes::from(msg));
        }
    }

    fn forge_reply(&mut self, request: Signed<Request>) {
        let reply = Reply::new(self.config.id, request.data().sequence(), CommandResult::default());
        let signed = Signed::from_signer(reply, &self.config.private_key).unwrap();
        if let Ok(msg) = serialize(&signed) {
            let Some(client_addr) = self.clients.addr(request.data().client()) else { return };
            log::info!("Forging reply for request {:?}", request.data().id());
            self.sender.send(client_addr, Bytes::from(msg));
        }
    }

    fn store_last_regency_number(&mut self, message: &Message) {
        if let Ok(sync) = deserialize_no_log::<Synchronization<C::Proof>>(&message.data) {
            let reg = match sync {
                Synchronization::Stop(reg, _)
                | Synchronization::StopData(reg, _)
                | Synchronization::Sync(reg, _) => reg,
            };
            self.last_regency = self.last_regency.max(reg);
        }
    }
}
