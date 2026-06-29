use crate::types::{ClientAddr, ReplicaAddr, Request};

#[cfg(test)]
use mockall::automock;

/// VP-Consensus interface from the paper.
#[cfg_attr(test, automock)]
pub trait VPConsensus {
    /// VP-Propose
    // TODO Figure out how to pass gamma
    fn propose<'a>(
        &self, instance: u64, leader: &ReplicaAddr, batch: Vec<&'a (Request, ClientAddr)>,
    );

    /// VP-Timeout
    fn timeout(&self, instance: u64, leader: &ReplicaAddr);
}
