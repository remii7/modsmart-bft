use std::net::SocketAddr;

pub type PublicKey = ed25519_dalek::VerifyingKey;
pub type PrivateKey = ed25519_dalek::SigningKey;
pub type Signature = ed25519_dalek::Signature;

/// Set of trusted nodes that carries both their addresses and their public keys for signature
/// verification.
pub(crate) struct Trust {
    endpoints: Vec<SocketAddr>,
    keys: Vec<PublicKey>,
}

impl Trust {
    /// Creates a new [`Trust`] with the given address-public key pairs.
    pub fn new(nodes: Vec<(SocketAddr, PublicKey)>) -> Self {
        let endpoints = nodes.iter().map(|r| r.0).collect();
        let keys = nodes.into_iter().map(|r| r.1).collect();
        Self { endpoints, keys }
    }

    /// Returns the address of the given node by index if it exists, `None` otherwise.
    pub fn endpoint(&self, node_idx: usize) -> Option<SocketAddr> {
        self.endpoints.get(node_idx).copied()
    }

    /// Returns all known addresses.
    pub fn endpoints(&self) -> &[SocketAddr] {
        &self.endpoints
    }

    /// Returns the public key of the given node by index if it exists, `None` otherwise.
    pub fn public_key(&self, node_idx: usize) -> Option<&PublicKey> {
        self.keys.get(node_idx)
    }
}
