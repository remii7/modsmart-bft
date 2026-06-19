//! Provides data structures and logic related to replica behavior across all phases of the
//! Mod-SMaRT algorithm.

pub mod config;
pub mod replica;
pub mod state;

pub(crate) mod decision;
pub(crate) mod regency;
pub(crate) mod timeout;
