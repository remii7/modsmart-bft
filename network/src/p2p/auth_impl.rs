use std::{collections::HashSet, net::SocketAddr};

use bytes::{Bytes, BytesMut};

use crate::{
    crypto::{
        auth::{AuthError, Authenticator},
        signing::{PrivateKey, PublicKey, Signature, SignatureInner, Signer, Verifier},
    },
    trust::Trusted,
};

/// Simple authenticator that trusts peers from [`Trusted`] sets and signs messages with a
/// [`PrivateKey`].
#[derive(Clone)]
pub struct StandardAuth {
    private_key: PrivateKey,
    trusted: Vec<Trusted>,
}

impl StandardAuth {
    /// Creates a new `StandardAuth` with the given private key and sets of trusted peers.
    ///
    /// # Panics
    ///
    /// Will panic if any of the trusted sets share any addresses and/or public keys.
    pub fn new(private_key: PrivateKey, trusted: Vec<Trusted>) -> Self {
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

        Self { private_key, trusted }
    }
}

impl Authenticator for StandardAuth {
    fn is_trusted(&self, addr: SocketAddr) -> bool {
        self.trusted.iter().any(|t| t.addresses().contains(&addr))
    }

    fn sign_message(&self, data: Bytes) -> Result<Bytes, AuthError> {
        let mut data = BytesMut::from(data);
        let signature = self.private_key.sign_bytes(&data).map_err(AuthError::SigningFailed)?;
        data.extend_from_slice(&signature.0.to_bytes());
        Ok(data.freeze())
    }

    fn verify_message(&self, data: Bytes, from: SocketAddr) -> Result<Bytes, AuthError> {
        let (data, signature) = split_data_from_signature(&data)?;
        let Some(key) = self.public_key_of(from) else {
            return Err(AuthError::VerificationFailed(
                format!("Unknown address in message: {from}").into(),
            ));
        };
        if let Err(e) = key.verify_bytes(&data, &signature) {
            return Err(AuthError::VerificationFailed(
                format!("Invalid message from {from}: {e}").into(),
            ));
        }
        Ok(data)
    }

    fn signature_bytes(&self) -> usize {
        SignatureInner::BYTE_SIZE
    }
}

impl StandardAuth {
    fn public_key_of(&self, addr: SocketAddr) -> Option<&PublicKey> {
        self.trusted.iter().find_map(|t| t.public_key_by_addr(addr))
    }
}

fn split_data_from_signature(data: &Bytes) -> Result<(Bytes, Signature), AuthError> {
    let signature_start = data.len() - SignatureInner::BYTE_SIZE;
    let data_with_addr = data.slice(0..signature_start);
    let signature = Signature(
        SignatureInner::from_slice(&data[signature_start..])
            .map_err(|_| AuthError::VerificationFailed("Wrong signature format".into()))?,
    );
    Ok((data_with_addr, signature))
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
            signing::{PubKeyInner, PublicKey, Signer},
        },
        p2p::auth_impl::{StandardAuth, split_data_from_signature},
        trust::Trusted,
    };

    fn ips(addrs: &[&str]) -> Vec<SocketAddr> {
        addrs.iter().map(|addr| addr.parse().unwrap()).collect()
    }

    fn keys(n: usize) -> Vec<PublicKey> {
        (0..n).map(|_| derive_private_public_keys(&generate_key_pair()).1).collect()
    }

    #[test]
    fn constructor_accepts_unique_trusted_sets() {
        let trusted1 = Trusted::new(
            ips(&["127.0.0.1:5000", "127.0.0.1:5001"])
                .into_iter()
                .zip(keys(2).into_iter())
                .collect(),
        );
        let trusted2 = Trusted::new(
            ips(&["127.0.0.1:6000", "127.0.0.1:6001"])
                .into_iter()
                .zip(keys(2).into_iter())
                .collect(),
        );
        let private_key = derive_private_public_keys(&generate_key_pair()).0;
        StandardAuth::new(private_key, vec![trusted1, trusted2]);
    }

    #[test]
    fn constructor_panics_on_duplicate_addresses() {
        const DUPLICATE: &str = "127.0.0.1:5000";
        let trusted1 = Trusted::new(
            ips(&[DUPLICATE, "127.0.0.1:5001"]).into_iter().zip(keys(2).into_iter()).collect(),
        );
        let trusted2 = Trusted::new(
            ips(&[DUPLICATE, "127.0.0.1:6001"]).into_iter().zip(keys(2).into_iter()).collect(),
        );
        let private_key = derive_private_public_keys(&generate_key_pair()).0;
        assert_eq!(
            std::panic::catch_unwind(move || {
                StandardAuth::new(private_key, vec![trusted1, trusted2]);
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
        let private_key = derive_private_public_keys(&generate_key_pair()).0;
        assert_eq!(
            std::panic::catch_unwind(move || {
                StandardAuth::new(private_key, vec![trusted1, trusted2]);
            })
            .err()
            .and_then(|a| a.downcast_ref::<String>().map(|s| { s.contains(PEM) })),
            Some(true)
        );
    }

    #[test]
    fn is_trusted_returns_true_only_for_addresses_in_the_trusted_sets() {
        let trusted =
            Trusted::new(ips(&["127.0.0.1:5000"]).into_iter().zip(keys(1).into_iter()).collect());
        let private_key = derive_private_public_keys(&generate_key_pair()).0;
        let auth = StandardAuth::new(private_key, vec![trusted]);
        assert!(auth.is_trusted("127.0.0.1:5000".parse().unwrap()));
        assert!(!auth.is_trusted("127.0.0.1:1000".parse().unwrap()));
    }

    #[test]
    fn sign_message_produces_a_valid_signature() {
        let (private_key, public_key) = derive_private_public_keys(&generate_key_pair());
        let trusted = Trusted::new(
            ips(&["127.0.0.1:5000"]).into_iter().zip(std::iter::once(public_key)).collect(),
        );
        let auth = StandardAuth::new(private_key.clone(), vec![trusted]);

        let message = Bytes::from_static(b"test");
        let expected_signature = private_key.sign_bytes(&message).unwrap();

        let signed = auth.sign_message(message.clone()).unwrap();
        let (_, signature) = split_data_from_signature(&signed).unwrap();
        assert_eq!(signature.0, expected_signature.0);
    }

    #[test]
    fn verification_fails_if_address_is_unknown() {
        let keys: Vec<_> =
            (0..2).map(|_| derive_private_public_keys(&generate_key_pair())).collect();
        let trusted1 = Trusted::new(
            ips(&["127.0.0.1:5000"]).into_iter().zip(std::iter::once(keys[0].1)).collect(),
        );
        let trusted2 = Trusted::new(
            ips(&["127.0.0.1:6000"]).into_iter().zip(std::iter::once(keys[1].1)).collect(),
        );

        let signer = StandardAuth::new(keys[0].0.clone(), vec![trusted2]);
        let verifier = StandardAuth::new(keys[1].0.clone(), vec![trusted1]);
        let signed = signer.sign_message(Bytes::from_static(b"test")).unwrap();
        assert!(verifier.verify_message(signed, "127.0.0.1:1000".parse().unwrap()).is_err());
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

        let wrong_key = derive_private_public_keys(&generate_key_pair()).0;
        let signer = StandardAuth::new(wrong_key, vec![trusted2]);
        let verifier = StandardAuth::new(keys[1].0.clone(), vec![trusted1]);
        let signed = signer.sign_message(Bytes::from_static(b"test")).unwrap();
        assert!(verifier.verify_message(signed, "127.0.0.1:6000".parse().unwrap()).is_err());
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

        let signer = StandardAuth::new(keys[0].0.clone(), vec![trusted2]);
        let verifier = StandardAuth::new(keys[1].0.clone(), vec![trusted1]);
        let mut signed = BytesMut::from(signer.sign_message(Bytes::from_static(b"test")).unwrap());
        signed[0] = 0;
        assert!(
            verifier.verify_message(signed.freeze(), "127.0.0.1:5000".parse().unwrap()).is_err()
        );
    }
}
