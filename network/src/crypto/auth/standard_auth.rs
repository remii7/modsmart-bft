use std::{collections::HashSet, net::SocketAddr};

use bytes::{Bytes, BytesMut};

use crate::{
    crypto::{
        auth::{AuthError, Authenticator},
        signing::{PrivateKey, PublicKey, Signature},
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
    trusted_clients: Trusted,
    trusted_replicas: Trusted,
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
    pub fn new(
        private_key: PrivateKey, trusted_clients: Trusted, trusted_replicas: Trusted,
    ) -> Self {
        let mut seen_addrs = HashSet::new();
        let mut seen_keys = HashSet::new();

        for t in [&trusted_clients, &trusted_replicas] {
            for addr in t.addresses() {
                assert!(seen_addrs.insert(*addr), "Address {addr} defined multiple times");
            }
            for key in t.keys() {
                assert!(seen_keys.insert(*key), "Key {key} defined multiple times");
            }
        }

        let public_key = private_key.public_key();

        Self { private_key, public_key, trusted_clients, trusted_replicas }
    }

    #[inline]
    fn trusted(&self) -> [&Trusted; 2] {
        [&self.trusted_clients, &self.trusted_replicas]
    }
}

impl Authenticator for StandardAuth {
    fn is_trusted(&self, addr: SocketAddr) -> bool {
        self.trusted().iter().any(|t| t.addresses().contains(&addr))
    }

    fn sign_message(&self, data: Bytes) -> Result<Bytes, AuthError> {
        let mut data = BytesMut::from(data);
        data.extend_from_slice(self.public_key.as_bytes());
        let signature = self.private_key.sign_bytes(&data).map_err(AuthError::SigningFailed)?;
        data.extend_from_slice(&signature.to_bytes());
        Ok(data.freeze())
    }

    fn verify_message(&self, data: Bytes) -> Result<(Bytes, SocketAddr), AuthError> {
        let (data, to_verify, public_key, signature) = extract_components(&data)?;
        let Some(addr) = self.trusted().iter().find_map(|t| t.addr_by_public_key(&public_key))
        else {
            return Err(AuthError::VerificationFailed(
                format!("Unknown public key in message: {public_key}").into(),
            ));
        };
        if let Err(e) = public_key.verify_bytes(&to_verify, &signature) {
            return Err(AuthError::VerificationFailed(format!("Invalid signature: {e}").into()));
        }
        Ok((data, addr))
    }

    #[inline]
    fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    #[inline]
    fn clients(&self) -> &Trusted {
        &self.trusted_clients
    }

    #[inline]
    fn replicas(&self) -> &Trusted {
        &self.trusted_replicas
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
    use bytes::{Bytes, BytesMut};

    use crate::{
        crypto::{
            auth::{
                Authenticator,
                standard_auth::{StandardAuth, extract_components},
            },
            keygen::{derive_private_public_keys, generate_key_pair},
            signing::PublicKey,
        },
        trust::Trusted,
    };

    #[test]
    fn constructor_panics_on_duplicate_addresses() {
        const DUPLICATE_ADDR: &str = "127.0.0.1:5000";
        let keys: Vec<_> =
            (0..2).map(|_| derive_private_public_keys(&generate_key_pair())).collect();
        let trusted1 = Trusted::new(vec![(DUPLICATE_ADDR.parse().unwrap(), keys[0].1)]);
        let trusted2 = Trusted::new(vec![(DUPLICATE_ADDR.parse().unwrap(), keys[1].1)]);
        assert_eq!(
            std::panic::catch_unwind(move || {
                let _ = StandardAuth::new(keys[0].0.clone(), trusted1, trusted2);
            })
            .err()
            .and_then(|a| a.downcast_ref::<String>().map(|s| { s.contains(DUPLICATE_ADDR) })),
            Some(true)
        );
    }

    #[test]
    fn constructor_panics_on_duplicate_keys() {
        const PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
        MCowBQYDK2VwAyEAUqusu8socJVeoXHxV8FLfuTYYGhfBdJ8In+65lkbEvw=\n\
        -----END PUBLIC KEY-----\n\
        ";
        let public_key = PublicKey::from_pem(PEM).unwrap();
        let (private_key, _) = derive_private_public_keys(&generate_key_pair());
        let trusted1 = Trusted::new(vec![("127.0.0.1:5000".parse().unwrap(), public_key)]);
        let trusted2 = Trusted::new(vec![("127.0.0.1:6000".parse().unwrap(), public_key)]);
        assert_eq!(
            std::panic::catch_unwind(move || {
                let _ = StandardAuth::new(private_key, trusted1, trusted2);
            })
            .err()
            .and_then(|a| a
                .downcast_ref::<String>()
                .map(|s| { s.contains(&public_key.to_string()) })),
            Some(true)
        );
    }

    #[test]
    fn is_trusted_returns_true_only_for_addresses_in_the_trusted_sets() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let trusted = Trusted::new(vec![("127.0.0.1:5000".parse().unwrap(), public_key)]);
        let auth = StandardAuth::new(private_key, Trusted::empty(), trusted);
        assert!(auth.is_trusted("127.0.0.1:5000".parse().unwrap()));
        assert!(!auth.is_trusted("127.0.0.1:1000".parse().unwrap()));
    }

    #[test]
    fn sign_message_embeds_a_valid_public_key_and_signature() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let trusted = Trusted::new(vec![("127.0.0.1:5000".parse().unwrap(), public_key)]);
        let auth = StandardAuth::new(private_key.clone(), Trusted::empty(), trusted);

        let message = Bytes::from_static(b"test");
        let mut to_sign = BytesMut::from(message.clone());
        to_sign.extend_from_slice(public_key.as_bytes());
        let to_sign = to_sign.freeze();
        let expected_signature = private_key.sign_bytes(&to_sign).unwrap();

        let signed = auth.sign_message(message).unwrap();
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
        let signer = StandardAuth::new(wrong_private, trusted1.clone(), trusted2.clone());
        let verifier = StandardAuth::new(keys[1].0.clone(), trusted1, trusted2);
        let signed = signer.sign_message(Bytes::from_static(b"test")).unwrap();
        assert!(verifier.verify_message(signed).is_err());
    }

    #[test]
    fn verification_fails_if_message_was_tampered_with() {
        let keys: Vec<_> =
            (0..2).map(|_| derive_private_public_keys(&generate_key_pair())).collect();
        let trusted1 = Trusted::new(vec![("127.0.0.1:5000".parse().unwrap(), keys[0].1)]);
        let trusted2 = Trusted::new(vec![("127.0.0.1:6000".parse().unwrap(), keys[1].1)]);

        let signer = StandardAuth::new(keys[0].0.clone(), trusted1.clone(), trusted2.clone());
        let verifier = StandardAuth::new(keys[1].0.clone(), trusted1, trusted2);
        let mut signed = BytesMut::from(signer.sign_message(Bytes::from_static(b"test")).unwrap());
        signed[0] = 0;
        assert!(verifier.verify_message(signed.freeze()).is_err());
    }
}
