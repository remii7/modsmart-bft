use std::{error::Error, io::Write};

use serde::{Serialize, de::DeserializeOwned};

/// Serializes the given value as long as it implements `serde::Serialize`.
///
/// # Errors
///
/// This function will return an error if the value could not be serialized.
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

/// Deserializes the given value as long as it implements `serde::Deserialize`.
///
/// # Errors
///
/// This function will return an error if the value could not be deserialized.
pub fn deserialize<T: DeserializeOwned>(value: &[u8]) -> Result<T, Box<dyn Error + Send + Sync>> {
    deserialize_no_log(value)
        .inspect_err(|e| log::error!("Failed to deserialize {}: {e}", std::any::type_name::<T>()))
}

/// Deserializes the given value as long as it implements `serde::Deserialize`. Does not log
/// failures.
///
/// # Errors
///
/// This function will return an error if the value could not be deserialized.
pub fn deserialize_no_log<T: DeserializeOwned>(
    value: &[u8],
) -> Result<T, Box<dyn Error + Send + Sync>> {
    ciborium::from_reader(value).map_err(Box::from)
}

/// Serializes the given value and appends it to the given buffer.
///
/// # Errors
///
/// This function will return an error if the value could not be serialized.
pub fn serialize_into_writer<T, W>(
    value: &T, buf: &mut W,
) -> Result<(), Box<dyn Error + Send + Sync>>
where
    T: ?Sized + Serialize,
    W: Write,
{
    Ok(ciborium::into_writer(value, buf)?)
}
