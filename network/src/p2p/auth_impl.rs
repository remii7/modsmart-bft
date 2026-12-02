use std::{collections::HashSet, net::SocketAddr};

use bytes::{Bytes, BytesMut};

use crate::{
    crypto::{
        auth::{AuthError, Authenticator},
        signing::{PrivateKey, PublicKey, Signature, Signer, Verifier},
    },
    trust::Trusted,
};

/// Simple authenticator that trusts peers present in one of the [`Trusted`] sets passed
/// to the constructor. Messages are signed by first appending the sender's public key to them and
/// then generating the signature using the private key the authenticator was constructed with.
/// [`StandardAuth::sign_message`] appends the sender's public key first and the signature second
/// to the message.
#[derive(Clone)]
pub struct StandardAuth {
    private_key: PrivateKey,
    public_key: PublicKey,
    trusted: Vec<Trusted>,
}

impl StandardAuth {
    /// Creates a new `StandardAuth` with the given private key, public, key, and sets of trusted
    /// peers.
    ///
    /// # Panics
    ///
    /// Will panic if any of the trusted sets shares any addresses and/or public keys with the
    /// others.
    #[must_use]
    pub fn new(private_key: PrivateKey, public_key: PublicKey, trusted: Vec<Trusted>) -> Self {
        let mut seen_addrs = HashSet::new();
        let mut seen_keys = HashSet::new();

        for t in &trusted {
            for addr in t.addresses() {
                assert!(seen_addrs.insert(*addr), "Address {addr} defined multiple times");
            }
            for key in t.keys() {
                assert!(seen_keys.insert(*key), "Key {key} defined multiple times");
            }
        }

        Self { private_key, public_key, trusted }
    }
}

impl Authenticator for StandardAuth {
    fn is_trusted(&self, addr: SocketAddr) -> bool {
        self.trusted.iter().any(|t| t.addresses().contains(&addr))
    }

    fn sign_message(&self, data: Bytes) -> Result<Bytes, AuthError> {
        let mut data = BytesMut::from(data);
        data.extend_from_slice(self.public_key.0.as_bytes());
        let signature = self.private_key.sign_bytes(&data).map_err(AuthError::SigningFailed)?;
        data.extend_from_slice(&signature.0.to_bytes());
        Ok(data.freeze())
    }

    fn verify_message(&self, data: Bytes) -> Result<(Bytes, SocketAddr), AuthError> {
        let (data, to_verify, public_key, signature) = extract_components(&data)?;
        let Some(addr) = self.trusted.iter().find_map(|t| t.addr_by_public_key(&public_key)) else {
            return Err(AuthError::VerificationFailed(
                format!("Unknown public key in message: {public_key}").into(),
            ));
        };
        if let Err(e) = public_key.verify_bytes(&to_verify, &signature) {
            return Err(AuthError::VerificationFailed(format!("Invalid signature: {e}").into()));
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

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use bytes::{Bytes, BytesMut};
    use ed25519_dalek::pkcs8::DecodePublicKey;

    use crate::{
        crypto::{
            auth::Authenticator,
            keygen::{derive_private_public_keys, generate_key_pair},
            signing::{PubKeyInner, PublicKey, Signer, Verifier},
        },
        p2p::auth_impl::{StandardAuth, extract_components},
        trust::Trusted,
    };

    fn ips(addrs: &[&str]) -> Vec<SocketAddr> {
        addrs.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    fn keys(n: usize) -> Vec<PublicKey> {
        (0..n).map(|_| derive_private_public_keys(&generate_key_pair()).1).collect()
    }

    #[test]
    fn constructor_panics_on_duplicate_addresses() {
        const DUPLICATE: &str = "127.0.0.1:5000";
        let trusted1 =
            Trusted::new(ips(&[DUPLICATE, "127.0.0.1:5001"]).into_iter().zip(keys(2)).collect());
        let trusted2 =
            Trusted::new(ips(&[DUPLICATE, "127.0.0.1:6001"]).into_iter().zip(keys(2)).collect());
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        assert_eq!(
            std::panic::catch_unwind(move || {
                let _ = StandardAuth::new(private_key, public_key, vec![trusted1, trusted2]);
            })
            .err()
            .and_then(|a| a.downcast_ref::<String>().map(|s| { s.contains(DUPLICATE) })),
            Some(true)
        );
    }

    #[test]
    fn constructor_panics_on_duplicate_keys() {
        const PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
        MCowBQYDK2VwAyEAUqusu8socJVeoXHxV8FLfuTYYGhfBdJ8In+65lkbEvw=\n\
        -----END PUBLIC KEY-----\n\
        ";
        let key = PublicKey(PubKeyInner::from_public_key_pem(PEM).unwrap());
        let trusted1 =
            Trusted::new(ips(&["127.0.0.1:5000"]).into_iter().zip(std::iter::once(key)).collect());
        let trusted2 =
            Trusted::new(ips(&["127.0.0.1:6000"]).into_iter().zip(std::iter::once(key)).collect());
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        assert_eq!(
            std::panic::catch_unwind(move || {
                let _ = StandardAuth::new(private_key, public_key, vec![trusted1, trusted2]);
            })
            .err()
            .and_then(|a| a.downcast_ref::<String>().map(|s| { s.contains(PEM) })),
            Some(true)
        );
    }

    #[test]
    fn is_trusted_returns_true_only_for_addresses_in_the_trusted_sets() {
        let trusted = Trusted::new(ips(&["127.0.0.1:5000"]).into_iter().zip(keys(1)).collect());
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let auth = StandardAuth::new(private_key, public_key, vec![trusted]);
        assert!(auth.is_trusted("127.0.0.1:5000".parse().unwrap()));
        assert!(!auth.is_trusted("127.0.0.1:1000".parse().unwrap()));
    }

    #[test]
    fn sign_message_embeds_a_valid_public_key_and_signature() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let trusted = Trusted::new(
            ips(&["127.0.0.1:5000"]).into_iter().zip(std::iter::once(public_key)).collect(),
        );
        let auth = StandardAuth::new(private_key.clone(), public_key, vec![trusted]);

        let message = Bytes::from_static(b"test");
        let mut to_sign = BytesMut::from(message.clone());
        to_sign.extend_from_slice(public_key.0.as_bytes());
        let to_sign = to_sign.freeze();
        let expected_signature = private_key.sign_bytes(&to_sign).unwrap();

        let signed = auth.sign_message(message).unwrap();
        let (_, to_verify, pubkey, signature) = extract_components(&signed).unwrap();
        assert_eq!(signature.0, expected_signature.0);
        assert!(pubkey.verify_bytes(&to_verify, &signature).is_ok());
    }

    #[test]
    fn verification_fails_if_message_was_signed_with_the_wrong_key() {
        let keys: Vec<_> =
            (0..2).map(|_| derive_private_public_keys(&generate_key_pair())).collect();
        let trusted1 = Trusted::new(
            ips(&["127.0.0.1:5000"]).into_iter().zip(std::iter::once(keys[0].1)).collect(),
        );
        let trusted2 = Trusted::new(
            ips(&["127.0.0.1:6000"]).into_iter().zip(std::iter::once(keys[1].1)).collect(),
        );

        let (wrong_private, _) = derive_private_public_keys(&generate_key_pair());
        let signer = StandardAuth::new(wrong_private, keys[0].1, vec![trusted2]);
        let verifier = StandardAuth::new(keys[1].0.clone(), keys[1].1, vec![trusted1]);
        let signed = signer.sign_message(Bytes::from_static(b"test")).unwrap();
        assert!(verifier.verify_message(signed).is_err());
    }

    #[test]
    fn verification_fails_if_message_was_tampered_with() {
        let keys: Vec<_> =
            (0..2).map(|_| derive_private_public_keys(&generate_key_pair())).collect();
        let trusted1 = Trusted::new(
            ips(&["127.0.0.1:5000"]).into_iter().zip(std::iter::once(keys[0].1)).collect(),
        );
        let trusted2 = Trusted::new(
            ips(&["127.0.0.1:6000"]).into_iter().zip(std::iter::once(keys[1].1)).collect(),
        );

        let signer = StandardAuth::new(keys[0].0.clone(), keys[0].1, vec![trusted2]);
        let verifier = StandardAuth::new(keys[1].0.clone(), keys[1].1, vec![trusted1]);
        let mut signed = BytesMut::from(signer.sign_message(Bytes::from_static(b"test")).unwrap());
        signed[0] = 0;
        assert!(verifier.verify_message(signed.freeze()).is_err());
    }
}
