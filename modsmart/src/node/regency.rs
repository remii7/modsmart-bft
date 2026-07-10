use std::collections::{HashMap, HashSet, hash_map::Entry};

use crate::{
    common::derive_f,
    crypto::Verifiable,
    node::log::DecisionLog,
    trust::Trusted,
    types::{ClientAddr, ReplicaAddr, ReplicaId, RequestsById, Sequence},
};

pub(crate) type RegencyNumber = usize;

/// Handles part of the synchronization phase by tracking `Stop`, `StopData` and `Sync` messages and
/// their respective quorums.
pub(crate) struct Regency {
    replica_id: ReplicaId,
    current: RegencyNumber, // creg
    next: RegencyNumber,    // nreg
    replica_count: usize,
    f: usize,
    state: RegencyState,
    stop_tracker: HashMap<RegencyNumber, HashSet<ReplicaAddr>>,
    tmp: RequestsById,
    stopdata_tracker: HashMap<RegencyNumber, HashMap<ReplicaAddr, DecisionLog>>,
    sync_tracker: HashSet<RegencyNumber>,
}

enum RegencyState {
    Stable,
    Changing,
}

pub(crate) enum StopQuorum {
    NotReached,
    GreaterThanF(RequestsById),
    GreaterThan2F(RequestsById),
}

pub(crate) enum RegencyError {
    NotStable,
    NotChanging,
}

pub(crate) enum StopError {
    OutOfSync,
}

pub(crate) enum StopDataError {
    OutOfSync,
    WrongLeader,
    InvalidLog,
}

pub(crate) enum SyncError {
    OutOfSync,
}

impl Regency {
    /// Creates a new [`Regency`] for a replica with the given `replica_id` and the total number
    /// of replicas.
    pub fn new(replica_id: ReplicaId, replica_count: usize) -> Self {
        Self {
            replica_id,
            current: 0,
            next: 0,
            replica_count,
            f: derive_f(replica_count),
            state: RegencyState::Stable,
            stop_tracker: HashMap::default(),
            tmp: HashMap::default(),
            stopdata_tracker: HashMap::default(),
            sync_tracker: HashSet::default(),
        }
    }

    /// Returns the current regency number (`creg`).
    pub fn current(&self) -> RegencyNumber {
        self.current
    }

    /// Returns the next regency number (`nreg`).
    pub fn next(&self) -> RegencyNumber {
        self.next
    }

    /// Returns the id of the current leader (`creg mod |R|`).
    pub fn current_leader_id(&self) -> ReplicaId {
        self.current % self.replica_count
    }

    /// Returns `true` if the synchronization phase is in progress, `false` otherwise.
    pub fn changing(&self) -> bool {
        matches!(self.state, RegencyState::Changing)
    }

    /// Begins the synchronization phase.
    ///
    /// # Errors
    ///
    /// This function will return an error if a regency change is already in progress.
    pub fn start_change(&mut self) -> Result<(), RegencyError> {
        match self.state {
            RegencyState::Stable => {
                self.next = self.current + 1;
                self.state = RegencyState::Changing;
                Ok(())
            }
            RegencyState::Changing => Err(RegencyError::NotStable),
        }
    }

    /// Ends the ongoing synchronization phase.
    ///
    /// # Errors
    ///
    /// This function will return an error if the current regency is stable.
    pub fn end_change(&mut self) -> Result<(), RegencyError> {
        match self.state {
            RegencyState::Changing => {
                self.tmp.clear();
                self.state = RegencyState::Stable;
                Ok(())
            }
            RegencyState::Stable => Err(RegencyError::NotChanging),
        }
    }

    /// Stores the given requests sent as part of a Stop message if this is the first Stop sent by
    /// the given replica.
    /// Returns a `StopQuorum` containing `M'` if either the `f + 1` or the `2f + 1` quorum
    /// thresholds have been reached, otherwise returns `StopQuorum::NotReached`.
    ///
    /// # Errors
    ///
    /// This function will return an error if the given regency number is different from the
    /// expected next regency.
    pub fn try_add_stop_vote(
        &mut self, regency: RegencyNumber, sender: ReplicaAddr, requests: RequestsById,
        last_seq: &HashMap<ClientAddr, Sequence>, clients: &Trusted,
    ) -> Result<StopQuorum, StopError> {
        if self.current + 1 != regency {
            return Err(StopError::OutOfSync);
        }
        if let Entry::Vacant(e) = self.stop_tracker.entry(regency) {
            e.insert(HashSet::default());
        }
        self.stop_tracker.get_mut(&regency).unwrap().insert(sender);
        self.tmp.extend(requests);
        let quorum = self.get_quorum_status(regency, last_seq, clients);
        if matches!(quorum, StopQuorum::GreaterThan2F(_)) {
            self.current = self.next;
        }
        Ok(quorum)
    }

    fn get_quorum_status(
        &self, regency: RegencyNumber, last_seq: &HashMap<ClientAddr, Sequence>, clients: &Trusted,
    ) -> StopQuorum {
        let n_replies = self.stop_tracker[&regency].len();
        if n_replies <= self.f {
            return StopQuorum::NotReached;
        }

        let m_prime = self
            .tmp
            .iter()
            .filter(|&r| {
                let Some(key) = clients.public_key_by_addr(r.1.client()) else {
                    return false;
                };
                r.1.verify(key).is_ok() && r.1.sequence() > last_seq[&r.1.client()]
            })
            .map(|e| (*e.0, e.1.clone()))
            .collect();

        if n_replies > 2 * self.f && self.next > self.current {
            StopQuorum::GreaterThan2F(m_prime)
        } else {
            StopQuorum::GreaterThanF(m_prime)
        }
    }

    /// Stores the given log for the given regency number if this is the first `StopData` message
    /// sent by the given replica and the log validity predicate returns true.
    /// Finally, returns all logs that were collected for the given regency if a quorum of '|R| - f'
    /// valid logs has been reached, `None` otherwise.
    pub fn try_add_stopdata_log(
        &mut self, regency: RegencyNumber, log: DecisionLog, sender: ReplicaAddr,
        replicas: &Trusted,
    ) -> Result<Option<HashMap<ReplicaAddr, DecisionLog>>, StopDataError> {
        // I'm assuming that, at line 24 of algo 3, the value of 'creg' that comes with StopData
        // needs to match with that of the local creg var.
        if regency != self.current {
            return Err(StopDataError::OutOfSync);
        }
        if self.replica_id != self.current_leader_id() {
            return Err(StopDataError::WrongLeader);
        }
        if !(log.has_no_gaps() && log.all_valid(|r| replicas.public_key(r))) {
            return Err(StopDataError::InvalidLog);
        }

        if let Entry::Vacant(e) = self.stopdata_tracker.entry(regency) {
            e.insert(HashMap::default());
        }
        self.stopdata_tracker.get_mut(&regency).unwrap().insert(sender, log);
        if self.stopdata_tracker[&regency].len() < self.replica_count - self.f {
            return Ok(None);
        }
        Ok(Some(self.stopdata_tracker[&regency].clone()))
    }

    /// Checks whether the given Sync logs sent by the new leader are valid.
    /// Returns the largest log for the given regency if a quorum of '|R| - f' valid logs has been
    /// reached, `None` otherwise.
    ///
    /// # Errors
    ///
    /// Returns `SyncError::OutOfSync` if there is no ongoing synchronization for the given regency.
    pub fn check_sync_logs(
        &mut self, regency: RegencyNumber, logs: HashMap<ReplicaAddr, DecisionLog>,
        replicas: &Trusted,
    ) -> Result<Option<DecisionLog>, SyncError> {
        if !self.needs_syncing(regency) {
            return Err(SyncError::OutOfSync);
        }
        let valid: Vec<_> = logs
            .into_values()
            .filter(|l| l.has_no_gaps() && l.all_valid(|r| replicas.public_key(r)))
            .collect();
        if valid.len() < self.replica_count - self.f {
            return Ok(None);
        }
        self.sync_tracker.insert(regency);
        Ok(valid.into_iter().max_by_key(DecisionLog::len))
    }

    fn needs_syncing(&self, reg: RegencyNumber) -> bool {
        reg == self.current && self.current == self.next && !self.sync_tracker.contains(&reg)
    }
}
