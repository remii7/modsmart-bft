use std::{error::Error, fmt, net::SocketAddr, sync::Arc};

use bytes::{Bytes, BytesMut};

use crate::{
    common::DynError,
    crypto::signing::{PublicKey, Signature},
    keyring::Keyring,
};

#[cfg(test)]
use mockall::automock;

/// Signs and verifies sequences of bytes sent/received by a TCP peer to help identify senders
/// using ephemeral addresses.
#[cfg_attr(test, automock)]
pub(super) trait Authenticator: Send + Sync + 'static {
    /// Returns a new message by appending this peer's public key to the given message, signing it,
    /// then appending the signature.
    ///
    /// # Errors
    ///
    /// Will return an error if signature creation fails.
    fn sign(&self, data: Bytes) -> Result<Bytes, AuthError>;

    /// Verifies the signature of the given message (which is assumed to have been signed using
    /// `Authenticator::sign_message`) and, if validation succeeds, returns the message stripped
    /// of its signature and the sender's public key and pairs it with the sender address.
    ///
    /// # Errors
    ///
    /// Will return an error if the given message does not include a valid signature or if the
    /// public key appended to the message is unknown.
    fn verify(&self, data: Bytes) -> Result<(Bytes, SocketAddr), AuthError>;
}

pub(super) struct StandardAuth<K: Keyring> {
    ring: Arc<K>,
}

impl<K: Keyring> StandardAuth<K> {
    /// Creates a new `StandardAuth` with the given [`Keyring`].
    #[must_use]
    pub fn new(ring: Arc<K>) -> Self {
        Self { ring }
    }
}

impl<K: Keyring> Authenticator for StandardAuth<K> {
    fn sign(&self, data: Bytes) -> Result<Bytes, AuthError> {
        let mut data = BytesMut::from(data);
        data.extend_from_slice(self.ring.public_key().as_bytes());
        let signature =
            self.ring.private_key().sign_bytes(&data).map_err(AuthError::SigningFailed)?;
        data.extend_from_slice(&signature.to_bytes());
        Ok(data.freeze())
    }

    fn verify(&self, data: Bytes) -> Result<(Bytes, SocketAddr), AuthError> {
        let (data, to_verify, public_key, signature) = extract_components(&data)?;
        let Some(addr) = [self.ring.clients(), self.ring.replicas()]
            .iter()
            .find_map(|t| t.addr_by_public_key(&public_key))
        else {
            return Err(AuthError::VerificationFailed(format!(
                "Unknown public key in message: {public_key}"
            )));
        };
        if let Err(e) = public_key.verify_bytes(&to_verify, &signature) {
            return Err(AuthError::VerificationFailed(format!("Invalid signature: {e}")));
        }
        Ok((data, addr))
    }
}

/// (Actual message, message + public key, public key, signature)
fn extract_components(data: &Bytes) -> Result<(Bytes, Bytes, PublicKey, Signature), AuthError> {
    let signature_start = data.len().saturating_sub(Signature::LENGTH);
    let public_key_start = signature_start.saturating_sub(PublicKey::LENGTH);
    if public_key_start == 0 {
        return Err(AuthError::VerificationFailed("Unexpected message end".into()));
    }

    let pubkey_bytes: &[u8; PublicKey::LENGTH] = &data[public_key_start..signature_start]
        .try_into()
        .map_err(|_| AuthError::VerificationFailed("Wrong public key length".into()))?;
    let public_key = PublicKey::from_bytes(pubkey_bytes)
        .map_err(|_| AuthError::VerificationFailed("Failed to parse public key".into()))?;

    let signature_bytes: &[u8; Signature::LENGTH] = &data[signature_start..]
        .try_into()
        .map_err(|_| AuthError::VerificationFailed("Wrong signature length".into()))?;
    let signature = Signature::from_bytes(signature_bytes);

    let to_verify = data.slice(0..signature_start);
    let data = data.slice(0..public_key_start);

    Ok((data, to_verify, public_key, signature))
}

impl<K: Keyring> Clone for StandardAuth<K> {
    fn clone(&self) -> Self {
        Self { ring: self.ring.clone() }
    }
}

#[derive(Debug)]
pub enum AuthError {
    SigningFailed(DynError),
    VerificationFailed(String),
}

impl Error for AuthError {}
impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::SigningFailed(e) => write!(f, "Failed to sign message: {e}"),
            AuthError::VerificationFailed(e) => write!(f, "Failed to verify signature: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::{Bytes, BytesMut};

    use crate::{
        crypto::keygen::{derive_private_public_keys, generate_key_pair},
        keyring::{Keyring, SimpleKeyring},
        peer::tcp::auth::{Authenticator, StandardAuth, extract_components},
        trust::Trusted,
    };

    #[test]
    fn sign_message_embeds_a_valid_public_key_and_signature() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let trusted = Trusted::new(vec![("127.0.0.1:5000".parse().unwrap(), public_key)]);
        let ring = Arc::new(SimpleKeyring::new(private_key, Trusted::empty(), trusted));
        let auth = StandardAuth::new(ring.clone());

        let message = Bytes::from_static(b"test");
        let mut to_sign = BytesMut::from(message.clone());
        to_sign.extend_from_slice(public_key.as_bytes());
        let to_sign = to_sign.freeze();
        let expected_signature = ring.private_key().sign_bytes(&to_sign).unwrap();

        let signed = auth.sign(message).unwrap();
        let (_, to_verify, pubkey, signature) = extract_components(&signed).unwrap();
        assert_eq!(signature, expected_signature);
        assert!(pubkey.verify_bytes(&to_verify, &signature).is_ok());
    }

    #[test]
    fn verification_fails_if_message_was_signed_with_an_unknown_key() {
        let keys: Vec<_> =
            (0..2).map(|_| derive_private_public_keys(&generate_key_pair())).collect();
        let trusted1 = Trusted::new(vec![("127.0.0.1:5000".parse().unwrap(), keys[0].1)]);
        let trusted2 = Trusted::new(vec![("127.0.0.1:6000".parse().unwrap(), keys[1].1)]);

        let (wrong_private, _) = derive_private_public_keys(&generate_key_pair());
        let signer = StandardAuth::new(Arc::new(SimpleKeyring::new(
            wrong_private,
            trusted1.clone(),
            trusted2.clone(),
        )));
        let verifier =
            StandardAuth::new(Arc::new(SimpleKeyring::new(keys[1].0.clone(), trusted1, trusted2)));
        let signed = signer.sign(Bytes::from_static(b"test")).unwrap();
        assert!(verifier.verify(signed).is_err());
    }

    #[test]
    fn verification_fails_if_message_was_tampered_with() {
        let keys: Vec<_> =
            (0..2).map(|_| derive_private_public_keys(&generate_key_pair())).collect();
        let trusted1 = Trusted::new(vec![("127.0.0.1:5000".parse().unwrap(), keys[0].1)]);
        let trusted2 = Trusted::new(vec![("127.0.0.1:6000".parse().unwrap(), keys[1].1)]);

        let signer = StandardAuth::new(Arc::new(SimpleKeyring::new(
            keys[0].0.clone(),
            trusted1.clone(),
            trusted2.clone(),
        )));
        let verifier =
            StandardAuth::new(Arc::new(SimpleKeyring::new(keys[1].0.clone(), trusted1, trusted2)));
        let mut signed = BytesMut::from(signer.sign(Bytes::from_static(b"test")).unwrap());
        signed[0] = 0;
        assert!(verifier.verify(signed.freeze()).is_err());
    }
}
