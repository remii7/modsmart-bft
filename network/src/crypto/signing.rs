use std::error::Error;

use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use serde::{Deserialize, Serialize};

#[derive(Clone)]
pub struct PrivateKey(pub(super) PrivKeyInner);
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct PublicKey(pub(super) PubKeyInner);
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Signature(pub(super) SignatureInner);

pub(super) type PrivKeyInner = ed25519_dalek::SigningKey;
pub(super) type PubKeyInner = ed25519_dalek::VerifyingKey;
pub(super) type SignatureInner = ed25519_dalek::Signature;

/// Wrapper over any type a cryptographic signature may be produced for.
#[derive(Serialize, Deserialize, Clone)]
pub struct Signed<T> {
    data: T,
    signature: Signature,
}

/// Type that can be converted to a sequence of bytes for cryptographic signing.
pub trait Signable {
    /// Converts this value to a sequence of bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the conversion fails. Depends on the implementation.
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>>;
}

/// Type that can generate cryptographic signatures for any `Signable` type.
pub trait Signer {
    /// Produces a cryptographic signature for a `Signable` value.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic signature could not be generated.
    fn sign(&self, signable: &impl Signable) -> Result<Signature, Box<dyn Error + Send + Sync>>;

    /// Produces a cryptographic signature for a sequence of bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic signature could not be generated.
    fn sign_bytes(&self, bytes: &[u8]) -> Result<Signature, Box<dyn Error + Send + Sync>>;
}

/// Type that can verify cryptographic signatures of any `Signable` type.
pub trait Verifier {
    /// Verifies the validity of the given signature with respect to the given `Signable` value.
    ///
    /// # Errors
    ///
    /// Returns an error if signature verification against this verifier fails.
    fn verify(
        &self, signable: &impl Signable, signature: &Signature,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;

    /// Verifies the validity of the given signature with respect to the given sequence of bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if signature verification against this verifier fails.
    fn verify_bytes(
        &self, bytes: &[u8], signature: &Signature,
    ) -> Result<(), Box<dyn Error + Send + Sync>>;
}

impl<T: Signable> Signed<T> {
    /// Generates a `Signature` for the given data using the given signer, then wraps both data and
    /// signature in a `Signed<T>` value.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic signature could not be generated.
    pub fn with_signer(
        data: T, signer: &impl Signer,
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

impl Signer for PrivateKey {
    fn sign(&self, signable: &impl Signable) -> Result<Signature, Box<dyn Error + Send + Sync>> {
        let bytes = signable.to_bytes()?;
        self.sign_bytes(&bytes)
    }

    fn sign_bytes(&self, bytes: &[u8]) -> Result<Signature, Box<dyn Error + Send + Sync>> {
        Ok(Signature(ed25519_dalek::Signer::sign(&self.0, bytes)))
    }
}

impl Verifier for PublicKey {
    fn verify(
        &self, signable: &impl Signable, signature: &Signature,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let bytes = signable.to_bytes()?;
        self.verify_bytes(&bytes, signature)
    }

    fn verify_bytes(
        &self, bytes: &[u8], signature: &Signature,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        Ok(ed25519_dalek::Verifier::verify(&self.0, bytes, &signature.0)?)
    }
}

impl PublicKey {
    /// Length in bytes of a public key.
    pub const LENGTH: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

    /// Reads a public key in PEM format.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or the key is not in a valid format.
    pub fn from_pem(pem: &str) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(PublicKey(ed25519_dalek::VerifyingKey::from_public_key_pem(pem)?))
    }

    /// Creates a `PublicKey` from the given byte sequence.
    ///
    /// # Errors
    ///
    /// Will return an error if the given sequence is not a valid ed25519 public key.
    pub fn from_bytes(bytes: &[u8; Self::LENGTH]) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(PublicKey(PubKeyInner::from_bytes(bytes)?))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LENGTH] {
        self.0.as_bytes()
    }
}

impl PrivateKey {
    /// Reads a private key in PKCS8 format.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or the key is not in a valid format.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(PrivateKey(ed25519_dalek::SigningKey::from_pkcs8_pem(pem)?))
    }

    /// Returns the public key corresponding to this private key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }
}

impl Signature {
    /// Length in bytes of a signature.
    pub const LENGTH: usize = SignatureInner::BYTE_SIZE;

    /// Creates a `Signature` from the given byte sequence.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; Self::LENGTH]) -> Self {
        Signature(SignatureInner::from_bytes(bytes))
    }

    #[must_use]
    pub fn to_bytes(&self) -> [u8; Self::LENGTH] {
        self.0.to_bytes()
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0.as_bytes()))
    }
}

impl Ord for PublicKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.as_bytes().cmp(other.0.as_bytes())
    }
}

impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
