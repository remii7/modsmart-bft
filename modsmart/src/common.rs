pub type NodeId = usize;
pub type NodeAddr = std::net::SocketAddr;

pub type ConsensusInstance = u64;
pub type RegencyNumber = usize;

pub(crate) type Sequence = u64;

pub type Command = Vec<u8>;
pub type CommandResult = Vec<u8>;

/// Computes the maximum number of tolerated faulty replicas `f` according to the paper.
#[must_use]
pub(crate) fn derive_f(replica_count: usize) -> usize {
    (replica_count - 1) / 3
}

/// Returns the id of the current leader (`creg mod |R|`).
#[must_use]
pub fn select_leader(regency: RegencyNumber, replica_count: usize) -> NodeId {
    regency % replica_count
}
