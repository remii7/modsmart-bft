use std::collections::{HashMap, HashSet, hash_map::Entry};

use crate::{
    common::{NodeId, RegencyNumber, derive_f},
    replica::{
        logs::{DecisionLog, RequestsById},
        vpconsensus::DecisionProof,
    },
};

/// Handles part of the synchronization phase by tracking `Stop`, `StopData` and `Sync` messages and
/// their respective quorums.
pub struct Regency<TDecisionProof: DecisionProof> {
    replica_id: NodeId,
    replica_count: usize,
    f: usize,
    current: RegencyNumber, // creg
    next: RegencyNumber,    // nreg
    state: RegencyState,
    stop_tracker: HashMap<RegencyNumber, HashSet<NodeId>>,
    tmp: RequestsById,
    stopdata_tracker: HashMap<RegencyNumber, HashMap<NodeId, DecisionLog<TDecisionProof>>>,
    sync_tracker: HashSet<RegencyNumber>,
}

enum RegencyState {
    Stable,
    Changing,
}

pub(crate) enum RegencyError {
    NotStable,
    NotChanging,
}

pub(crate) enum StopQuorum {
    NotReached,
    Reached(StopQuorumThreshold, RequestsById),
}

pub(crate) enum StopQuorumThreshold {
    GreaterThanF,
    GreaterThan2F,
}

pub(crate) enum StopError {
    /// Contains the expected sequence number.
    OutOfSync(RegencyNumber),
}

pub(crate) enum StopDataError {
    OutOfSync,
    WrongLeader,
    InvalidLog,
}

pub(crate) enum SyncError {
    OutOfSync,
}

impl<TDecisionProof: DecisionProof> Regency<TDecisionProof> {
    /// Creates a new [`Regency`] for a replica with the given `replica_id` and the total number
    /// of replicas.
    pub(crate) fn new(replica_id: NodeId, replica_count: usize) -> Self {
        Self {
            replica_id,
            replica_count,
            f: derive_f(replica_count),
            current: 0,
            next: 0,
            state: RegencyState::Stable,
            stop_tracker: HashMap::default(),
            tmp: HashMap::default(),
            stopdata_tracker: HashMap::default(),
            sync_tracker: HashSet::default(),
        }
    }

    /// Returns this replica's ID.
    #[must_use]
    pub fn my_id(&self) -> NodeId {
        self.replica_id
    }

    /// Returns the current regency number (`creg`).
    #[must_use]
    pub fn current(&self) -> RegencyNumber {
        self.current
    }

    /// Returns the next regency number (`nreg`).
    #[must_use]
    pub fn next(&self) -> RegencyNumber {
        self.next
    }

    /// Returns the id of the current leader (`creg mod |R|`).
    #[must_use]
    pub fn current_leader_id(&self) -> NodeId {
        crate::common::select_leader(self.current, self.replica_count)
    }

    /// Returns `true` if the synchronization phase is in progress, `false` otherwise.
    #[must_use]
    pub fn changing(&self) -> bool {
        matches!(self.state, RegencyState::Changing)
    }

    /// Begins the synchronization phase.
    ///
    /// # Errors
    ///
    /// This function will return an error if a regency change is already in progress.
    pub(crate) fn start_change(&mut self) -> Result<(), RegencyError> {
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
    pub(crate) fn end_change(&mut self) -> Result<(), RegencyError> {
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
    /// Returns a `StopQuorum` containing `Tmp` if either the `f + 1` or the `2f + 1` quorum
    /// thresholds have been reached, otherwise returns `StopQuorum::NotReached`.
    ///
    /// # Errors
    ///
    /// This function will return an error if the given regency number is different from the
    /// expected next regency.
    pub(crate) fn try_add_stop_vote(
        &mut self, regency: RegencyNumber, sender: NodeId, requests: RequestsById,
    ) -> Result<StopQuorum, StopError> {
        let expected = self.current + 1;
        if expected != regency {
            return Err(StopError::OutOfSync(expected));
        }
        if let Entry::Vacant(e) = self.stop_tracker.entry(regency) {
            e.insert(HashSet::default());
        }
        self.stop_tracker.get_mut(&regency).unwrap().insert(sender);
        self.tmp.extend(requests);
        let quorum = self.get_quorum_status(regency);

        if matches!(quorum, StopQuorum::Reached(StopQuorumThreshold::GreaterThan2F, _)) {
            self.current = self.next;
        }
        Ok(quorum)
    }

    fn get_quorum_status(&self, regency: RegencyNumber) -> StopQuorum {
        let n_replies = self.stop_tracker[&regency].len();
        if n_replies <= self.f {
            return StopQuorum::NotReached;
        }

        let tmp = self.tmp.clone();
        if n_replies > 2 * self.f && self.next > self.current {
            StopQuorum::Reached(StopQuorumThreshold::GreaterThan2F, tmp)
        } else {
            StopQuorum::Reached(StopQuorumThreshold::GreaterThanF, tmp)
        }
    }

    /// Stores the given log for the given regency number if this is the first `StopData` message
    /// sent by the given replica and the log validity predicate returns true.
    /// Finally, returns all logs that were collected for the given regency if a quorum of '|R| - f'
    /// valid logs has been reached, `None` otherwise.
    pub(crate) fn try_add_stopdata_log<F>(
        &mut self, regency: RegencyNumber, log: DecisionLog<TDecisionProof>, sender: NodeId,
        verify: F,
    ) -> Result<Option<HashMap<NodeId, DecisionLog<TDecisionProof>>>, StopDataError>
    where
        F: Fn(&TDecisionProof) -> bool,
    {
        // I'm assuming that, at line 24 of algo 3, the value of 'creg' that comes with StopData
        // needs to match with that of the local creg var.
        if regency != self.current {
            return Err(StopDataError::OutOfSync);
        }
        if self.replica_id != self.current_leader_id() {
            return Err(StopDataError::WrongLeader);
        }
        if !(log.has_no_gaps() && log.all_valid(&verify)) {
            return Err(StopDataError::InvalidLog);
        }

        self.stopdata_tracker.entry(regency).or_default().insert(sender, log);
        if self.stopdata_tracker[&regency].len() < self.replica_count - self.f {
            return Ok(None);
        }
        Ok(Some(self.stopdata_tracker.remove(&regency).unwrap()))
    }

    /// Checks whether the given Sync logs sent by the new leader are valid.
    /// Returns the largest log for the given regency if a quorum of '|R| - f' valid logs has been
    /// reached, `None` otherwise.
    ///
    /// # Errors
    ///
    /// Returns `SyncError::OutOfSync` if there is no ongoing synchronization for the given regency.
    pub(crate) fn check_sync_logs<F>(
        &mut self, regency: RegencyNumber, logs: HashMap<NodeId, DecisionLog<TDecisionProof>>,
        verify: F,
    ) -> Result<Option<DecisionLog<TDecisionProof>>, SyncError>
    where
        F: Fn(&TDecisionProof) -> bool,
    {
        if !self.needs_syncing(regency) {
            return Err(SyncError::OutOfSync);
        }
        let valid: Vec<_> =
            logs.into_values().filter(|l| l.has_no_gaps() && l.all_valid(&verify)).collect();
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
