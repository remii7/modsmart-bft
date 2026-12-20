use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
};

use itertools::Itertools;
use network::{
    crypto::{
        digest::Digest,
        signing::{PublicKey, Signable, Signed},
    },
    trust::Trusted,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{
    common::{ConsensusInstance, Sequence},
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
    last_sequence: HashMap<PublicKey, Sequence>,
}

/// Contains signed requests to be applied via [`RequestLog::apply_update`].
pub struct BatchUpdate {
    delta: Vec<Signed<Request>>,
    last_seq: HashMap<PublicKey, Sequence>,
}

impl RequestLog {
    /// Returns an immutable reference to the `ToOrder` set.
    #[must_use]
    pub fn to_order(&self) -> &RequestsById {
        &self.to_order
    }

    /// Returns the ids of all requests in the `ToOrder` set as an iterator.
    pub fn ids(&self) -> impl Iterator<Item = &RequestId> {
        self.to_order.keys()
    }

    /// Returns the last sequence number used by the given client, or 0 if that client has not sent
    /// any requests yet.
    #[must_use]
    pub fn last_sequence(&self, client: &PublicKey) -> Sequence {
        *self.last_sequence.get(client).unwrap_or(&0)
    }

    /// Clones and returns a list of signed requests given their ids. Unknown ids are ignored.
    #[must_use]
    pub fn clone_by_id<'a>(
        &self, ids: impl Iterator<Item = &'a RequestId>,
    ) -> Vec<Signed<Request>> {
        ids.filter_map(|id| self.to_order.get(id).cloned()).collect()
    }

    fn validate_signature(
        request: &Signed<Request>, trusted_clients: &Trusted,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let client_pub_key = request.data().client();
        if !trusted_clients.is_trusted(client_pub_key) {
            return Err(format!("Unknown client: {client_pub_key}").into());
        }
        if let Err(e) = client_pub_key.verify(request) {
            return Err(format!("Invalid proof for request {}: {e}", request.data()).into());
        }
        if !request.data().validate_id() {
            return Err(format!("Request {} carries an invalid ID", request.data()).into());
        }
        Ok(())
    }

    fn validate_command(
        request: &Signed<Request>, state: &dyn State,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        if !state.is_command_valid(request.data().command()) {
            let e = format!("Request {} carries an invalid command", request.data());
            return Err(e.into());
        }
        Ok(())
    }

    fn validate_sequence(
        request: &Signed<Request>, last_seq: &HashMap<PublicKey, Sequence>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let client = request.data().client();
        let seq = request.data().sequence();
        let last_client_seq = last_seq.get(client).copied().unwrap_or(0);
        let expected = last_client_seq + 1;
        if !(last_client_seq == 0 || seq == expected) {
            return Err(format!(
                "Invalid request from c{client}: expected seq {expected}, got {seq}",
            )
            .into());
        }
        Ok(())
    }

    /// Returns `true` if a request with the given ID exists in the `ToOrder` set, `false`
    /// otherwise.
    #[must_use]
    pub fn is_already_validated(&self, id: &RequestId) -> bool {
        self.to_order.contains_key(id)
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
        if self.is_already_validated(request.data().id()) {
            return Err(format!("Request {} already present", request.data()).into());
        }
        Self::validate_signature(&request, trusted_clients)?;
        Self::validate_command(&request, state)?;
        Self::validate_sequence(&request, &self.last_sequence)?;
        self.last_sequence.insert(*request.data().client(), request.data().sequence());
        let id = *request.data().id();
        self.to_order.insert(id, request);
        Ok(())
    }

    /// Checks whether the signatures, sequence numbers, and commands of all given requests from
    /// a leader proposal are valid. If so, it returns a [`BatchUpdate`] containing only new
    /// requests from the batch.
    /// The value can then optionally be applied to this log via [`RequestLog::apply_update`].
    ///
    /// # Errors
    ///
    /// Returns an error if any request from the given batch is invalid.
    pub fn validate_proposed_batch<'a>(
        &self, batch: impl Iterator<Item = &'a Signed<Request>>, state: &dyn State,
        trusted_clients: &Trusted,
    ) -> Result<BatchUpdate, Box<dyn Error + Send + Sync>> {
        let mut temp_last_sequence = self.last_sequence.clone();
        let mut delta = Vec::<Signed<Request>>::new();
        // Make sure seq numbers appear monotonically, otherwise the last sequence check might
        // erroneously fail.
        for request in batch.sorted_by_key(|r| r.data().sequence()) {
            if self.is_already_validated(request.data().id()) {
                continue;
            }
            Self::validate_signature(request, trusted_clients)?;
            Self::validate_command(request, state)?;
            Self::validate_sequence(request, &temp_last_sequence)?;
            delta.push(request.clone());
            temp_last_sequence.insert(*request.data().client(), request.data().sequence());
        }
        Ok(BatchUpdate { delta, last_seq: temp_last_sequence })
    }

    /// Applies the given update returned by [`RequestLog::validate_proposed_batch`].
    pub fn apply_update(&mut self, update: BatchUpdate) {
        let n = update.delta.len();
        if n > 0 {
            log::info!("Adding {n} new request(s) from proposed batch");
        }
        for request in update.delta {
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

    /// Updates the sequence number for the given client if the given value is higher than the last
    /// known one.
    pub(crate) fn try_update_last_sequence(&mut self, client: &PublicKey, seq: Sequence) {
        if seq > self.last_sequence(client) {
            self.last_sequence.insert(*client, seq);
        }
    }
}

/// Container for [`Decision`] values.
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(bound = "TProof: DeserializeOwned")]
pub struct DecisionLog<TProof: DecisionProof> {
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
        if self.log.contains_key(&instance) {
            log::error!("A decision for instance {instance} was already logged!");
        }
        self.log.insert(instance, entry)
    }

    /// Gives ownership of this log's underlying data structure.
    pub(crate) fn into_underlying(self) -> BTreeMap<ConsensusInstance, (Decision, TProof)> {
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

    /// Returns `true` if the given predicate returns `true` for all decisions and proofs of this
    /// log, `false` otherwise.
    pub(crate) fn all<F>(&self, predicate: F) -> bool
    where
        F: FnMut((&u64, &(Decision, TProof))) -> bool,
    {
        self.log.iter().all(predicate)
    }
}

impl<TProof: DecisionProof> Signable for DecisionLog<TProof> {
    fn digest(&self) -> Digest {
        let mut maker = Digest::maker();
        for (instance, (decision, proof)) in &self.log {
            maker = maker
                .chain_update(&instance.to_be_bytes())
                .chain_update(decision.digest().as_bytes())
                .chain_update(proof.digest().as_bytes());
        }
        maker.finalize()
    }
}
