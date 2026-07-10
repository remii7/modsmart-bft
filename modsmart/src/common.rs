use std::error::Error;

use serde::{Serialize, de::DeserializeOwned};

/// Computes the maximum number of tolerated faulty replicas `f` according to the paper.
pub(crate) fn derive_f(replica_count: usize) -> usize {
    (replica_count - 1) / 3
}

pub fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
    let mut vec = Vec::new();
    match ciborium::into_writer(value, &mut vec) {
        Ok(()) => Ok(vec),
        Err(e) => {
            log::error!("Failed to serialize {}: {e}", std::any::type_name::<T>());
            Err(Box::from(e))
        }
    }
}

pub fn deserialize<T: DeserializeOwned>(value: &[u8]) -> Result<T, Box<dyn Error + Send + Sync>> {
    ciborium::from_reader(value)
        .inspect_err(|e| log::error!("Failed to deserialize {}: {e}", std::any::type_name::<T>()))
        .map_err(Box::from)
}
