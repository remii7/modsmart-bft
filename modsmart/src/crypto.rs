use std::error::Error;

pub type PublicKey = ed25519_dalek::VerifyingKey;
pub type PrivateKey = ed25519_dalek::SigningKey;
pub type Signature = ed25519_dalek::Signature;

pub trait Verifiable {
    /// Checks the signature of this object against the given public key.
    ///
    /// # Errors
    ///
    /// TODO
    fn verify(&self, public_key: &PublicKey) -> Result<(), Box<dyn Error + Send + Sync>>;
}
