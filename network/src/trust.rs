use std::net::SocketAddr;

use crate::crypto::signing::PublicKey;

pub type NodeId = usize;

/// Set of trusted nodes that stores their addresses and public keys.
/// Addresses are used for communication between nodes, while public keys are needed for signature
/// verification of [`Signed`] messages by replicas and node authentication via [`Authenticator`].
#[derive(Clone)]
pub struct Trusted {
    addresses: Vec<SocketAddr>,
    keys: Vec<PublicKey>,
}

impl Trusted {
    /// Creates a new [`Trusted`] set with the given addresses and public keys.
    /// Nodes are implicitly ordered by public key.
    ///
    /// # Panics
    ///
    /// Panics if the given list is empty or if any address or key appears multiple times.
    #[must_use]
    pub fn new(mut nodes: Vec<(SocketAddr, PublicKey)>) -> Self {
        assert!(!nodes.is_empty(), "Given node list is empty");

        nodes.sort_by_key(|it| it.1);

        let mut addresses = Vec::with_capacity(nodes.len());
        let mut keys = Vec::with_capacity(nodes.len());
        for node in nodes {
            assert!(!addresses.contains(&node.0), "Address {} defined multiple times", node.0);
            assert!(!keys.contains(&node.1), "Key {:?} defined multiple times", node.1);
            addresses.push(node.0);
            keys.push(node.1);
        }

        Self { addresses, keys }
    }

    /// Creates an empty `Trusted` set.
    #[must_use]
    pub fn empty() -> Self {
        Self { addresses: vec![], keys: vec![] }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.addresses.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns all known addresses.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Returns all known public keys.
    #[must_use]
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    // Returns `true` if the given public key is part of this set, `false` otherwise.
    #[must_use]
    pub fn is_trusted(&self, public_key: &PublicKey) -> bool {
        self.keys.contains(public_key)
    }

    /// Returns the address of the given node by index if it exists, `None` otherwise.
    #[must_use]
    pub fn addr_by_id(&self, id: NodeId) -> Option<SocketAddr> {
        self.addresses.get(id).copied()
    }

    /// Returns the address corresponding to the given public key if it exists, `None` otherwise.
    #[must_use]
    pub fn addr_by_public_key(&self, public_key: &PublicKey) -> Option<SocketAddr> {
        self.keys.iter().position(|it| it == public_key).map(|i| self.addresses[i])
    }

    /// Returns the public key of the given node by index if it exists, `None` otherwise.
    #[must_use]
    pub fn public_key_by_id(&self, id: NodeId) -> Option<&PublicKey> {
        self.keys.get(id)
    }

    /// Returns the id associated to the given address if it exists, `None` otherwise.
    #[must_use]
    pub fn id_by_addr(&self, addr: SocketAddr) -> Option<NodeId> {
        self.addresses.iter().position(|it| it == &addr)
    }

    /// Returns the id associated to the given public key if it exists, `None` otherwise.
    #[must_use]
    pub fn id_by_public_key(&self, public_key: &PublicKey) -> Option<NodeId> {
        self.keys.iter().position(|it| it == public_key)
    }
}
