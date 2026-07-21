use std::error::Error;

use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct PrivateKey(pub(crate) PrivKeyInner);
#[derive(Copy, Clone)]
pub struct PublicKey(pub(crate) PubKeyInner);

pub(crate) type PrivKeyInner = ed25519_dalek::SigningKey;
pub(crate) type PubKeyInner = ed25519_dalek::VerifyingKey;

pub type CertificateDer<'a> = rustls::pki_types::CertificateDer<'a>;
pub type PrivatePkcs8KeyDer<'a> = rustls::pki_types::PrivatePkcs8KeyDer<'a>;

/// Wrapper over any type a cryptographic signature may be produced for.
#[derive(Serialize, Deserialize, Clone)]
pub struct Signed<T> {
    data: T,
    // TODO Make this generic so that Request can have a fixed-size proof?
    signature: Vec<u8>,
}

/// Converts an object to a format suitable for cryptographic signing.
pub trait Signable {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>;
}

/// Produces a cryptographic signature for a `Signable` type.
pub trait Signer<T: Signable> {
    fn sign(&self, signable: &T) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>;
}

/// Verifies the signature of a `Signable` type.
pub trait Verifier<T: Signable> {
    fn verify(&self, signable: &T, signature: &[u8]) -> Result<(), Box<dyn Error + Send + Sync>>;
}

impl<T> Signed<T> {
    pub fn new(data: T, signature: Vec<u8>) -> Self {
        Self { data, signature }
    }

    pub fn data(&self) -> &T {
        &self.data
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

impl<T: Signable> Signer<T> for PrivateKey {
    fn sign(&self, signable: &T) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        let bytes = signable.to_bytes()?;
        let signature: ed25519_dalek::Signature = ed25519_dalek::Signer::sign(&self.0, &bytes);
        Ok(signature.to_vec())
    }
}

impl<T: Signable> Verifier<T> for PublicKey {
    fn verify(&self, signable: &T, signature: &[u8]) -> Result<(), Box<dyn Error + Send + Sync>> {
        let bytes = signable.to_bytes()?;
        let signature = ed25519_dalek::Signature::from_slice(signature)?;
        Ok(ed25519_dalek::Verifier::verify(&self.0, &bytes, &signature)?)
    }
}
