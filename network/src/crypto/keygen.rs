use ed25519_dalek::pkcs8::DecodePrivateKey;
use rcgen::{CertificateParams, KeyPair};

use crate::crypto::signing::{CertificateDer, PrivateKey, PublicKey, Signature, SignatureInner};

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
/// See [`ed25519_dalek::SigningKey::from_pkcs8_der`].
#[must_use]
pub fn derive_private_public_keys(pair: &KeyPair) -> (PrivateKey, PublicKey) {
    let signing_key = ed25519_dalek::SigningKey::from_pkcs8_der(&pair.serialize_der()).unwrap();
    let verifying_key = signing_key.verifying_key();
    (PrivateKey(signing_key), PublicKey(verifying_key))
}

/// Creates a self-signed certificate using the given [`KeyPair`].
///
/// # Panics
///
/// See [`CertificateParams::new`].
#[must_use]
pub fn self_signed_cert(pair: &KeyPair, hostname: &str) -> CertificateDer<'static> {
    let params = CertificateParams::new(vec![hostname.into()]).unwrap();
    params.self_signed(pair).unwrap().der().clone()
}

/// Generates an empty signature (a 64-byte array of 0s).
///
/// # Panics
///
/// See [`SignatureInner::from_slice`].
#[must_use]
pub fn empty_signature() -> Signature {
    Signature(SignatureInner::from_slice(&[0u8; 64]).unwrap())
}
