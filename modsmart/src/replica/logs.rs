use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
};

use network::{
    crypto::signing::{Signable, Signed, Verifier},
    trust::Trusted,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_wrapper::serialize;

use crate::{
    common::{ConsensusInstance, NodeId, Sequence},
    replica::vpconsensus::{Decision, DecisionProof},
    request::{Request, RequestId},
    state::State,
};

/// Signed requests identified by their IDs.
pub type RequestsById = HashMap<RequestId, Signed<Request>>;

/// Holds the `ToOrder` set of requests and keeps track of the last sequence number used by every
/// client.
#[derive(Default)]
pub struct RequestLog {
    to_order: RequestsById,
    last_sequence: HashMap<NodeId, Sequence>,
}

/// Contains signed requests and an updated `lastSeq` to be applied via
/// [`RequestLog::apply_update`].
pub struct BatchUpdate {
    batch: Vec<Signed<Request>>,
    last_seq: HashMap<NodeId, Sequence>,
}

enum ValidationResult {
    Valid,
    AlreadyPresent,
}

impl RequestLog {
    /// Returns an immutable reference to the `ToOrder` set.
    #[must_use]
    pub fn to_order(&self) -> &RequestsById {
        &self.to_order
    }

    /// Returns the ids of all requests in the `ToOrder` set as an iterator.
    pub fn ids(&self) -> impl Iterator<Item = RequestId> {
        self.to_order.keys().copied()
    }

    /// Returns the last sequence number used by the given client, or 0 if that client has not sent
    /// any requests yet.
    #[must_use]
    pub fn last_sequence(&self, client: &NodeId) -> Sequence {
        *self.last_sequence.get(client).unwrap_or(&0)
    }

    /// Clones and returns a list of signed requests given their ids. Unknown ids are ignored.
    #[must_use]
    pub fn get_by_id(&self, ids: &[RequestId]) -> Vec<Signed<Request>> {
        self.to_order.iter().filter(|e| ids.contains(e.0)).map(|e| e.1.clone()).collect()
    }

    /// Equivalent to the gamma predicate checks described in the normal phase section of the paper.
    fn validate_request(
        &self, request: &Signed<Request>, trusted_clients: &Trusted, state: &dyn State,
        seqs: &HashMap<NodeId, Sequence>,
    ) -> Result<ValidationResult, Box<dyn Error + Send + Sync>> {
        let id = *request.data().id();
        let client = request.data().client();
        let Some(client_pub_key) = trusted_clients.public_key(client) else {
            return Err(format!("Unknown client (c{client})").into());
        };
        if let Err(e) = client_pub_key.verify(request.data(), request.signature()) {
            return Err(format!("Invalid proof for request {:?}: {e}", request.data().id()).into());
        }

        if self.is_already_validated(&id) {
            return Ok(ValidationResult::AlreadyPresent);
        }

        if !state.is_command_valid(request.data().command()) {
            let e = format!("Invalid batch: request {id:?} carries an invalid command");
            return Err(e.into());
        }
        let expected = seqs.get(&client).copied().unwrap_or(0) + 1;
        if request.data().sequence() != expected {
            return Err(format!(
                "Invalid request from c{}: sequence is {}, expected {expected}",
                id.0, id.1,
            )
            .into());
        }
        Ok(ValidationResult::Valid)
    }

    /// Checks whether the signature, sequence number, and command of the given request are valid.
    /// If so, it adds the request to this log and updates the last sequence number used by the
    /// client that sent it.
    ///
    /// # Errors
    ///
    /// Will return an error if the request is not valid.
    pub fn try_add(
        &mut self, request: Signed<Request>, trusted_clients: &Trusted, state: &dyn State,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let res = self.validate_request(&request, trusted_clients, state, &self.last_sequence)?;
        let id = *request.data().id();
        if matches!(res, ValidationResult::AlreadyPresent) {
            return Err(format!("Request {id:?} already present").into());
        }
        self.last_sequence.insert(request.data().client(), request.data().sequence());
        self.to_order.insert(id, request);
        Ok(())
    }

    /// Returns `true` if a request with the given ID exists in the `ToOrder` set, `false`
    /// otherwise.
    #[must_use]
    pub fn is_already_validated(&self, id: &RequestId) -> bool {
        self.to_order.contains_key(id)
    }

    /// Checks whether the signatures, sequence numbers, and commands of all given requests are
    /// valid. If so, it returns a [`RequestLogUpdate`] containing the batch and seq number updates
    /// that can then optionally be applied to this log via [`RequestLog::apply_update`].
    ///
    /// # Errors
    ///
    /// Returns an error if any request from the given batch is invalid.
    pub fn validate_batch(
        &self, batch: &[Signed<Request>], state: &dyn State, trusted_clients: &Trusted,
    ) -> Result<BatchUpdate, Box<dyn Error + Send + Sync>> {
        let mut temp_last_sequence = self.last_sequence.clone();
        let mut batch = batch.to_owned();
        // Make sure seq numbers appear monotonically, otherwise the last sequence check might
        // erroneously fail.
        batch.sort_by_key(|r| r.data().sequence());
        for request in &batch {
            self.validate_request(request, trusted_clients, state, &temp_last_sequence)?;
            temp_last_sequence.insert(request.data().client(), request.data().sequence());
        }
        Ok(BatchUpdate { batch, last_seq: temp_last_sequence })
    }

    /// Applies the given update returned by [`RequestLog::validate_batch`].
    pub fn apply_update(&mut self, update: BatchUpdate) {
        for request in update.batch {
            self.to_order.insert(*request.data().id(), request);
        }
        self.last_sequence = update.last_seq;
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

/// Container for [`Decision`] values.
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(bound = "TProof: DeserializeOwned")]
pub(crate) struct DecisionLog<TProof: DecisionProof> {
    log: BTreeMap<ConsensusInstance, (Decision, TProof)>,
}

impl<TProof: DecisionProof> DecisionLog<TProof> {
    /// Creates a new [`DecisionLog`].
    pub(crate) fn new() -> Self {
        Self { log: BTreeMap::default() }
    }

    /// TODO This should probably error out or something if an existing decision is replaced.
    ///
    /// Inserts the given decision and proof into this log, and optionally returns the old value if
    /// an entry with the same instance number exists.
    pub(crate) fn insert(&mut self, entry: (Decision, TProof)) -> Option<(Decision, TProof)> {
        let instance = *entry.0.instance();
        self.log.insert(instance, entry)
    }

    /// Consumes this `DecisionLog` and gives ownership of the underlying log to the caller.
    pub(crate) fn into(self) -> BTreeMap<ConsensusInstance, (Decision, TProof)> {
        self.log
    }

    /// Returns the number of entries stored in this log.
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
