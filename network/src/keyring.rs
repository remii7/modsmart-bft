use std::{collections::HashSet, net::SocketAddr};

use crate::{
    crypto::signing::{PrivateKey, PublicKey},
    trust::Trusted,
};

#[cfg(test)]
use mockall::automock;

/// Contains the public keys and addresses of all trusted nodes in the system, plus a private key
/// belonging to the node that will use a specific `Keyring` instance.
#[cfg_attr(test, automock)]
pub trait Keyring: Send + Sync + 'static {
    /// Returns `true` if the given address belongs to a trusted peer, `false` otherwise.
    fn is_trusted(&self, addr: SocketAddr) -> bool;

    /// Returns the set of trusted clients known to this `IdentityHolder`.
    fn clients(&self) -> &Trusted;

    /// Returns the set of trusted replicas known to this `IdentityHolder`.
    fn replicas(&self) -> &Trusted;

    /// Returns the private key of the peer using this `Keyring`.
    fn private_key(&self) -> &PrivateKey;

    /// Returns the public key of the peer using this `IdentityHolder`.
    fn public_key(&self) -> &PublicKey;
}

pub struct SimpleKeyring {
    private_key: PrivateKey,
    public_key: PublicKey,
    trusted_clients: Trusted,
    trusted_replicas: Trusted,
}

impl SimpleKeyring {
    /// Creates a new `SimpleKeyring` with the given private key and sets of trusted peers.
    ///
    /// # Panics
    ///
    /// Will panic if any of the trusted sets share any addresses and/or public keys.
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
}

impl Keyring for SimpleKeyring {
    fn is_trusted(&self, addr: SocketAddr) -> bool {
        [&self.trusted_clients, &self.trusted_replicas]
            .iter()
            .any(|t| t.addresses().contains(&addr))
    }

    #[inline]
    fn private_key(&self) -> &PrivateKey {
        &self.private_key
    }

    #[inline]
    fn public_key(&self) -> &PublicKey {
        &self.public_key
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

#[cfg(test)]
mod tests {
    use crate::{
        crypto::{
            keygen::{derive_private_public_keys, generate_key_pair},
            signing::PublicKey,
        },
        keyring::{Keyring, SimpleKeyring},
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
                let _ = SimpleKeyring::new(keys[0].0.clone(), trusted1, trusted2);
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
                let _ = SimpleKeyring::new(private_key, trusted1, trusted2);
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
        let ring = SimpleKeyring::new(private_key, Trusted::empty(), trusted);
        assert!(ring.is_trusted("127.0.0.1:5000".parse().unwrap()));
        assert!(!ring.is_trusted("127.0.0.1:1000".parse().unwrap()));
    }
}
