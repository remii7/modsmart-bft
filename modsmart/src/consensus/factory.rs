use network::{crypto::signing::PrivateKey, p2p::peer::PeerSender, trust::Trusted};

use crate::{consensus::ConsensusManager, replica::vpconsensus::VPConsensusFactory};

/// Factory for [`ConsensusManager`].
pub struct ConsensusFactory<S: PeerSender> {
    sender: S,
}

impl<S: PeerSender> ConsensusFactory<S> {
    // Creates a new `ConsensusFactory`. The given [`PeerSender`] will be passed on to the
    // [`ConsensusManager`] created by this factory and should be able to communicate with the same
    // set of replicas and clients as the replica that will own the consensus module.
    pub fn new(sender: S) -> Self {
        Self { sender }
    }
}

impl<S: PeerSender> VPConsensusFactory<ConsensusManager<S>> for ConsensusFactory<S> {
    fn create(
        self, trusted_replicas: Trusted, trusted_clients: Trusted, key: PrivateKey,
    ) -> ConsensusManager<S> {
        ConsensusManager::new(self.sender, trusted_replicas, trusted_clients, key)
    }
}
