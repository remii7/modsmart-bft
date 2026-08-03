use std::{error::Error, path::Path};

use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct PrivateKey(pub(crate) PrivKeyInner);
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct PublicKey(pub(crate) PubKeyInner);
#[derive(Copy, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct Signature(pub(crate) SignatureInner);

pub(crate) type PrivKeyInner = ed25519_dalek::SigningKey;
pub(crate) type PubKeyInner = ed25519_dalek::VerifyingKey;
pub(crate) type SignatureInner = ed25519_dalek::Signature;

pub type CertificateDer<'a> = rustls::pki_types::CertificateDer<'a>;
pub type PrivatePkcs8KeyDer<'a> = rustls::pki_types::PrivatePkcs8KeyDer<'a>;

/// Wrapper over any type a cryptographic signature may be produced for.
#[derive(Serialize, Deserialize, Clone)]
pub struct Signed<T> {
    data: T,
    signature: Signature,
}

/// Type that can be converted to a format suitable for cryptographic signing.
pub trait Signable {
    /// Converts this value to a format suitable for cryptographic signing.
    ///
    /// # Errors
    ///
    /// Returns an error if the conversion fails. Depends on the implementation.
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>;
}

/// Type that can generate cryptographic signatures for any `Signable` type.
pub trait Signer<T: Signable> {
    /// Produces a cryptographic signature for a `Signable` value.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic signature could not be generated.
    fn sign(&self, signable: &T) -> Result<Signature, Box<dyn Error + Send + Sync>>;
}

/// Type that can verify cryptographic signatures of any `Signable` type.
pub trait Verifier<T: Signable> {
    /// Verifies the validity of the given signature with respect to the given `Signable` value.
    ///
    /// # Errors
    ///
    /// Returns an error if signature verification against this verifier fails.
    fn verify(
        &self, signable: &T, signature: &Signature,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;
}

impl<T: Signable> Signed<T> {
    /// Generates a `Signature` for the given data using the given signer, then wraps both data and
    /// signature in a `Signed<T>` value.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic signature could not be generated.
    pub fn from_signer(
        data: T, signer: &impl Signer<T>,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let signature = signer.sign(&data)?;
        Ok(Self::new(data, signature))
    }
}

impl<T> Signed<T> {
    /// Creates a `Signed<T>` value containing the given data and signature.
    pub fn new(data: T, signature: Signature) -> Self {
        Self { data, signature }
    }

    /// Returns a reference to the data wrapped by this `Signed<T>`.
    pub fn data(&self) -> &T {
        &self.data
    }

    /// Returns a reference to the signature of this `Signed<T>`.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }
}

impl<T> From<Signed<T>> for (T, Signature) {
    fn from(value: Signed<T>) -> Self {
        (value.data, value.signature)
    }
}

impl<T: Signable> Signer<T> for PrivateKey {
    fn sign(&self, signable: &T) -> Result<Signature, Box<dyn Error + Send + Sync>> {
        let bytes = signable.to_bytes()?;
        Ok(Signature(ed25519_dalek::Signer::sign(&self.0, &bytes)))
    }
}

impl<T: Signable> Verifier<T> for PublicKey {
    fn verify(
        &self, signable: &T, signature: &Signature,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let bytes = signable.to_bytes()?;
        Ok(ed25519_dalek::Verifier::verify(&self.0, &bytes, &signature.0)?)
    }
}

impl PublicKey {
    /// Reads a public key in PEM format from a file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or the key is not in a valid format.
    pub fn from_pem(path: &Path) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let pem = std::fs::read_to_string(path)?;
        Ok(PublicKey(ed25519_dalek::VerifyingKey::from_public_key_pem(&pem)?))
    }
}

impl PrivateKey {
    /// Reads a private key in PKCS8 format from a file.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or the key is not in a valid format.
    pub fn from_pkcs8_pem(path: &Path) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let pkcs8 = std::fs::read_to_string(path)?;
        Ok(PrivateKey(ed25519_dalek::SigningKey::from_pkcs8_pem(&pkcs8)?))
    }
}
