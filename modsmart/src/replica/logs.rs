use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
};

use network::crypto::signing::{Signable, Signed};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_wrapper::serialize;

use crate::{
    common::{ConsensusInstance, NodeId, Sequence},
    replica::vpconsensus::{Decision, DecisionProof},
    request::{Request, RequestId},
};

pub type RequestsById = HashMap<RequestId, Signed<Request>>;

/// Holds the `ToOrder` set of requests and keeps track of the last sequence number used by every
/// client.
#[derive(Default)]
pub struct RequestLog {
    to_order: RequestsById,
    last_sequence: HashMap<NodeId, Sequence>,
}

impl RequestLog {
    /// Returns an immutable reference to the `ToOrder` set.
    #[must_use]
    pub fn to_order(&self) -> &RequestsById {
        &self.to_order
    }

    pub fn ids(&self) -> impl Iterator<Item = RequestId> {
        self.to_order.keys().copied()
    }

    /// Returns the last sequence number used by the given client, or 0 if that client has not sent
    /// any requests yet.
    #[must_use]
    pub fn last_sequence(&self, client: &NodeId) -> Sequence {
        *self.last_sequence.get(client).unwrap_or(&0)
    }

    /// Returns the sequence number that the given client is expected to use for its next request.
    #[must_use]
    pub fn next_sequence(&self, client: &NodeId) -> Sequence {
        self.last_sequence(client) + 1
    }

    /// Clones and returns a list of signed requests given their ids. Unknown ids are ignored.
    #[must_use]
    pub fn get_by_id(&self, ids: &[RequestId]) -> Vec<Signed<Request>> {
        self.to_order.iter().filter(|e| ids.contains(e.0)).map(|e| e.1.clone()).collect()
    }

    /// Adds the given request to this log and updates the last sequence number used by the client
    /// that sent the request.
    ///
    /// # Errors
    ///
    /// Returns an error if the request comes with an unexpected sequence number.
    pub fn try_add(
        &mut self, request: Signed<Request>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let id = *request.data().id();
        let seq = self.next_sequence(&request.data().client());
        if request.data().sequence() != seq {
            return Err(format!(
                "Invalid request from r{}: sequence is {}, expected {seq}",
                id.0, id.1,
            )
            .into());
        }
        self.to_order.insert(id, request);
        self.last_sequence.insert(id.0, seq);
        Ok(())
    }

    /// Atomically adds the given batch to the `ToOrder` set. No changes will be made if any of
    /// the requests are not valid with respect to the given predicate.
    ///
    /// # Errors
    ///
    /// Returns an error if a request from the given batch is invalid.
    pub fn try_add_batch<F>(
        &mut self, batch: &[Signed<Request>], validate: F,
    ) -> Result<(), Box<dyn Error + Send + Sync>>
    where
        F: Fn(&Signed<Request>) -> Result<(), Box<dyn Error + Send + Sync>>,
    {
        // TODO Reduce the number of allocations
        let mut temp_last_sequence = self.last_sequence.clone();
        let mut batch = batch.to_owned();
        // Make sure seq numbers appear monotonically, otherwise the last sequence check might fail
        // too early
        batch.sort_by_key(|r| r.data().sequence());
        for request in &batch {
            let id = *request.data().id();
            if self.is_already_validated(&id) {
                continue;
            }

            validate(request)?;

            let client = request.data().client();
            let expected = temp_last_sequence.get(&client).copied().unwrap_or(0) + 1;
            if request.data().sequence() != expected {
                let msg = format!(
                    "Invalid request from {}: got seq {}, expected {expected}",
                    id.0, id.1,
                );
                return Err(msg.into());
            }
            temp_last_sequence.insert(client, expected);
        }

        for request in batch {
            self.to_order.insert(*request.data().id(), request);
        }
        std::mem::swap(&mut self.last_sequence, &mut temp_last_sequence);

        Ok(())
    }

    /// Returns `true` if a request with the given ID exists in the `ToOrder` set, `false`
    /// otherwise.
    #[must_use]
    pub fn is_already_validated(&self, id: &RequestId) -> bool {
        self.to_order.contains_key(id)
    }

    /// Removes the request with the given ID from the `ToOrder` set and returns it if it exists,
    /// otherwise returns `None`.
    pub(crate) fn remove(&mut self, id: &RequestId) -> Option<Signed<Request>> {
        self.to_order.remove(id)
    }

    /// Extends the `ToOrder` set with the given requests.
    pub(crate) fn extend(&mut self, other: RequestsById) {
        // Does last_sequence also need to be updated even though algorithm 3 doesn't show it?
        self.to_order.extend(other);
    }
}

/// Container for [`Decision`] objects.
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(bound = "TProof: DeserializeOwned")]
pub(crate) struct DecisionLog<TProof: DecisionProof> {
    log: BTreeMap<ConsensusInstance, (Decision, TProof)>,
}

impl<TProof: DecisionProof> DecisionLog<TProof> {
    pub(crate) fn new() -> Self {
        Self { log: BTreeMap::default() }
    }

    pub(crate) fn insert(&mut self, entry: (Decision, TProof)) -> Option<(Decision, TProof)> {
        let instance = *entry.0.instance();
        self.log.insert(instance, entry)
    }

    /// Consumes this `DecisionLog` and gives ownership of the underlying log to the caller.
    pub(crate) fn into(self) -> BTreeMap<ConsensusInstance, (Decision, TProof)> {
        self.log
    }

    pub(crate) fn len(&self) -> usize {
        self.log.len()
    }

    /// Returns the highest consensus instance of this `DecisionLog`, or `0` if it is empty.
    pub(crate) fn highest_instance(&self) -> ConsensusInstance {
        self.log.last_key_value().map_or(0, |it| *it.0)
    }

    /// Returns `true` if there are no consensus instances missing from this `DecisionLog`, `false`
    /// otherwise.
    pub(crate) fn has_no_gaps(&self) -> bool {
        self.log.keys().zip(self.log.keys().skip(1)).all(|(a, b)| *b == a + 1)
    }

    /// Verifies that all `Decision`s in this log have valid proofs based on the given verification
    /// logic.
    /// Returns `true` if all proofs are valid, `false` otherwise.
    pub(crate) fn all_valid<F>(&self, verify: F) -> bool
    where
        F: Fn(&Decision, &TProof) -> bool,
    {
        self.log.iter().all(|(_, (decision, proof))| verify(decision, proof))
    }
}

impl<TProof: DecisionProof> Signable for DecisionLog<TProof> {
    fn to_bytes(&self) -> Result<Vec<u8>, Box<dyn Error + Send + Sync>> {
        serialize(self)
    }
}
