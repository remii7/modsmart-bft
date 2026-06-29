use std::net::SocketAddr;

use serde::{Serialize, de::DeserializeOwned};

/// Computes the maximum number of tolerated faulty replicas `f` according to the paper.
pub(crate) fn derive_f(replica_count: usize) -> usize {
    (replica_count - 1) / 3
}

pub(crate) fn serialize<T: Serialize>(value: &T) -> Option<Vec<u8>> {
    let Ok(ser) = serde_bare::to_vec(&value) else {
        log::error!("Failed to serialize {}", std::any::type_name::<T>());
        return None;
    };
    Some(ser)
}

pub(crate) fn deserialize<T: DeserializeOwned>(value: &[u8], source: SocketAddr) -> Option<T> {
    let Ok(deser) = serde_bare::from_slice::<T>(value) else {
        log::error!("Failed to deserialize {} from {}", std::any::type_name::<T>(), source);
        return None;
    };
    Some(deser)
}
