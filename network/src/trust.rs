use std::net::SocketAddr;

use crate::crypto::signing::{CertificateDer, PublicKey};

/// Set of trusted nodes that stores their addresses, public keys and certificates.
/// Addresses are used for communication between nodes, while public keys and certificates are
/// needed for, respectively, signature verification of `Signed` messages and node identification
/// for messages received by `PeerReceiver` (the latter is done here because it shouldn't be
/// `PeerReceiver`'s responsibility to distinguish between clients and replicas).
#[derive(Clone)]
pub struct Trusted {
    addresses: Vec<SocketAddr>,
    keys: Vec<PublicKey>,
    certs: Vec<CertificateDer<'static>>,
}

impl Trusted {
    /// Creates a new [`Trusted`] set with the given addresses, public keys and certificates.
    ///
    /// # Panics
    ///
    /// Panics if the three given vectors are not of the same length.
    #[must_use]
    pub fn from_split(
        addrs: Vec<SocketAddr>, public_keys: Vec<PublicKey>, certs: Vec<CertificateDer<'static>>,
    ) -> Self {
        assert!(addrs.len() == public_keys.len() && addrs.len() == certs.len());
        Self { addresses: addrs, keys: public_keys, certs }
    }

    /// Creates a new [`Trusted`] set with the given addresses, public keys and certificates.
    #[must_use]
    pub fn new(nodes: Vec<(SocketAddr, PublicKey, CertificateDer<'static>)>) -> Self {
        let mut addresses = Vec::with_capacity(nodes.len());
        let mut keys = Vec::with_capacity(nodes.len());
        let mut certs = Vec::with_capacity(nodes.len());

        for node in nodes {
            addresses.push(node.0);
            keys.push(node.1);
            certs.push(node.2);
        }

        Self::from_split(addresses, keys, certs)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.addresses.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.addresses().is_empty()
    }

    /// Returns the address of the given node by index if it exists, `None` otherwise.
    #[must_use]
    pub fn addr(&self, node_idx: usize) -> Option<SocketAddr> {
        self.addresses.get(node_idx).copied()
    }

    /// Returns all known addresses.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Returns the public key of the given node by index if it exists, `None` otherwise.
    #[must_use]
    pub fn public_key(&self, node_idx: usize) -> Option<&PublicKey> {
        self.keys.get(node_idx)
    }

    /// Returns the certificate of the given node by index if it exists, `None` otherwise.
    #[must_use]
    pub fn cert(&self, id: usize) -> Option<&CertificateDer<'static>> {
        self.certs.get(id)
    }

    /// Returns the ID of the given node by certificate if it exists, `None` otherwise.
    #[must_use]
    pub fn id_by_cert(&self, cert: &CertificateDer<'static>) -> Option<usize> {
        self.certs.iter().position(|c| c == cert)
    }

    /// Returns all certificates.
    #[must_use]
    pub fn certs(&self) -> &[CertificateDer<'static>] {
        &self.certs
    }
}
