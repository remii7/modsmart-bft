use std::net::SocketAddr;

use crate::{crypto::pk::PublicKey, p2p::peer::Contact};

/// Set of trusted nodes that carries both their addresses and their public keys for signature
/// verification.
#[derive(Clone)]
pub struct Trusted {
    contacts: Vec<Contact>,
    keys: Vec<PublicKey>,
}

impl Trusted {
    /// Creates a new [`Trusted`] set with the given contact-public key pairs.
    #[must_use]
    pub fn new(nodes: Vec<(Contact, PublicKey)>) -> Self {
        let mut contacts = Vec::with_capacity(nodes.len());
        let mut keys = Vec::with_capacity(nodes.len());

        for node in nodes {
            contacts.push(node.0);
            keys.push(node.1);
        }

        Self { contacts, keys }
    }

    /// Returns the contact info of the given node by index if it exists, `None` otherwise.
    #[must_use]
    pub fn contact(&self, node_idx: usize) -> Option<Contact> {
        self.contacts.get(node_idx).cloned()
    }

    /// Returns the contact info of the given node by address if it exists, `None` otherwise.
    #[must_use]
    pub fn contact_by_addr(&self, addr: SocketAddr) -> Option<Contact> {
        self.contacts.iter().find(|c| c.address == addr).cloned()
    }

    /// Returns all known addresses.
    #[must_use]
    pub fn contacts(&self) -> &[Contact] {
        &self.contacts
    }

    /// Returns the public key of the given node by index if it exists, `None` otherwise.
    #[must_use]
    pub fn public_key(&self, node_idx: usize) -> Option<&PublicKey> {
        self.keys.get(node_idx)
    }

    /// Returns the public key of the given node by address if it exists, `None` otherwise.
    #[must_use]
    pub fn public_key_by_addr(&self, addr: SocketAddr) -> Option<&PublicKey> {
        match self.contacts.iter().position(|c| c.address == addr) {
            Some(idx) => self.keys.get(idx),
            None => None,
        }
    }
}
