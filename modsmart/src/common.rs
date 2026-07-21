/// Computes the maximum number of tolerated faulty replicas `f` according to the paper.
pub(crate) fn derive_f(replica_count: usize) -> usize {
    (replica_count - 1) / 3
}
