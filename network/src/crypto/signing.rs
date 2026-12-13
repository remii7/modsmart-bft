use std::error::Error;

use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use serde::{Deserialize, Serialize};

use crate::crypto::digest::Digest;

/// Type that can generate cryptographic signatures for any `Signable` type.
#[derive(Clone)]
pub struct PrivateKey(ed25519_dalek::SigningKey);

/// Type that can verify cryptographic signatures of any `Signable` type.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct PublicKey(ed25519_dalek::VerifyingKey);

/// Cryptographic signature created by a [`PrivateKey`] and verifiable via the corresponding
/// [`PublicKey`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Signature(ed25519_dalek::Signature);

/// Wrapper over any type a cryptographic signature may be produced for.
#[derive(Serialize, Deserialize, Clone)]
pub struct Signed<T> {
    data: T,
    signature: Signature,
}

/// Type from which a [`Digest`] can be computed for cryptographic signing.
pub trait Signable {
    /// Computes a [`Digest`] from the contents of this value.
    fn digest(&self) -> Digest;
}

impl<T: Signable> Signed<T> {
    /// Generates a `Signature` for the given data using the given signer, then wraps both data and
    /// signature in a `Signed<T>` value.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic signature could not be generated.
    pub fn with_signer(data: T, signer: &PrivateKey) -> Result<Self, Box<dyn Error + Send + Sync>> {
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

impl PublicKey {
    /// Length in bytes of a public key.
    pub const LENGTH: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

    /// Verifies the validity of the given signature with respect to the given `Signable` value.
    ///
    /// # Errors
    ///
    /// Returns an error if signature verification against this verifier fails.
    pub fn verify(
        &self, signable: &impl Signable, signature: &Signature,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.verify_bytes(signable.digest().as_bytes(), signature)
    }

    /// Verifies the validity of the given signature with respect to the given sequence of bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if signature verification against this verifier fails.
    pub fn verify_bytes(
        &self, bytes: &[u8], signature: &Signature,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        Ok(ed25519_dalek::Verifier::verify(&self.0, bytes, &signature.0)?)
    }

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
        Ok(PublicKey(ed25519_dalek::VerifyingKey::from_bytes(bytes)?))
    }

    /// Returns this `PublicKey` as a byte slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::LENGTH] {
        self.0.as_bytes()
    }
}

impl PrivateKey {
    /// Produces a cryptographic signature for a `Signable` value.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic signature could not be generated.
    pub fn sign(
        &self, signable: &impl Signable,
    ) -> Result<Signature, Box<dyn Error + Send + Sync>> {
        self.sign_bytes(signable.digest().as_bytes())
    }

    /// Produces a cryptographic signature for a sequence of bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if a cryptographic signature could not be generated.
    pub fn sign_bytes(&self, bytes: &[u8]) -> Result<Signature, Box<dyn Error + Send + Sync>> {
        Ok(Signature(ed25519_dalek::Signer::sign(&self.0, bytes)))
    }

    /// Reads a private key in PKCS8 PEM format.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or the key is not in a valid format.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(PrivateKey(ed25519_dalek::SigningKey::from_pkcs8_pem(pem)?))
    }
    ///
    /// Reads a private key in PKCS8 DER format.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or the key is not in a valid format.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Ok(PrivateKey(ed25519_dalek::SigningKey::from_pkcs8_der(der)?))
    }

    /// Returns the public key corresponding to this private key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }
}

impl Signature {
    /// Length in bytes of a signature.
    pub const LENGTH: usize = ed25519_dalek::Signature::BYTE_SIZE;

    /// Creates a `Signature` from the given byte sequence.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; Self::LENGTH]) -> Self {
        Signature(ed25519_dalek::Signature::from_bytes(bytes))
    }

    /// Converts this `Signature` to a byte array.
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

impl<T: Signable> Signable for Signed<T> {
    fn digest(&self) -> Digest {
        Digest::maker()
            .chain_update(self.data().digest().as_bytes())
            .chain_update(&self.signature().to_bytes())
            .finalize()
    }
}
