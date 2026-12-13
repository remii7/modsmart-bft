use rcgen::KeyPair;

use crate::crypto::signing::{PrivateKey, PublicKey, Signature};

/// Generates a new [`KeyPair`].
///
/// # Panics
///
/// See [`KeyPair::generate_for`].
#[must_use]
pub fn generate_key_pair() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap()
}

/// Extracts a pair or (private key, public key) from the given [`KeyPair`].
///
/// # Panics
///
/// See [`PrivateKey::from_pkcs8_der`].
#[must_use]
pub fn derive_private_public_keys(pair: &KeyPair) -> (PrivateKey, PublicKey) {
    let private_key = PrivateKey::from_pkcs8_der(&pair.serialize_der()).unwrap();
    let public_key = private_key.public_key();
    (private_key, public_key)
}

/// Generates an empty signature (a 64-byte array of 0s).
#[must_use]
pub fn empty_signature() -> Signature {
    Signature::from_bytes(&[0u8; _])
}
