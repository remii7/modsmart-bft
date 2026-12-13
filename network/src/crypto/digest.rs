use std::hash::Hash;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const LENGTH: usize = 32;

/// Fixed-size hash digest produced by a [`DigestMaker`].
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug, Hash)]
pub struct Digest([u8; LENGTH]);

/// Used for creating [`Digest`]s.
pub struct DigestMaker(Sha256);

impl Digest {
    /// Creates a new [`DigestMaker`].
    #[must_use]
    pub fn maker() -> DigestMaker {
        DigestMaker(Sha256::new())
    }

    /// Returns this digest as a byte slice.
    #[inline]
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl DigestMaker {
    /// Hashes the given data into this `DigestMaker`.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.0, data);
    }

    /// Hashes the given data into this `DigestMaker` and returns the latter.
    #[must_use]
    pub fn chain_update(mut self, data: &[u8]) -> Self {
        self.update(data);
        self
    }

    /// Consumes this `DigestMaker` and returns the calculated [`Digest`].
    #[must_use]
    pub fn finalize(self) -> Digest {
        Digest(self.0.finalize().into())
    }
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}
