use std::collections::{HashMap, HashSet, hash_map::Entry};

use crate::{
    common::derive_f,
    types::{ClientId, ReplicaId, RequestsById, Sequence},
};

pub(crate) type Regency = usize;

pub(crate) struct RegencyManager {
    // Add epochs?
    current: Regency,
    next: Regency,
    replica_count: usize,
    f: usize,
    state: RegencyState,
    replies: HashMap<Regency, HashSet<ReplicaId>>,
    tmp: RequestsById,
}

pub(crate) enum RegencyState {
    Stable,
    Synchronizing,
}

pub(crate) enum Quorum {
    NotReached,
    GreaterThanF(RequestsById),
    GreaterThan2F(RequestsById),
}

pub(crate) enum RegencyError {
    NotStable,
    OutOfSyncNumber,
}

impl RegencyManager {
    pub fn new(replica_count: usize) -> Self {
        Self {
            current: 0,
            next: 0,
            replica_count,
            f: derive_f(replica_count),
            state: RegencyState::Stable,
            replies: HashMap::default(),
            tmp: HashMap::default(),
        }
    }

    pub fn leader_idx(&self) -> usize {
        self.current % self.replica_count
    }

    pub fn is_syncing(&self) -> bool {
        matches!(self.state, RegencyState::Synchronizing)
    }

    pub fn start_syncing(&mut self) -> Result<(), RegencyError> {
        match self.state {
            RegencyState::Stable => {
                self.next = self.current + 1;
                self.state = RegencyState::Synchronizing;
                Ok(())
            }
            RegencyState::Synchronizing => Err(RegencyError::NotStable),
        }
    }

    pub fn add_vote(
        &mut self, regency: Regency, replica: ReplicaId, requests: RequestsById,
        last_seq: &HashMap<ClientId, Sequence>,
    ) -> Result<Quorum, RegencyError> {
        if self.current + 1 != regency {
            return Err(RegencyError::OutOfSyncNumber);
        }
        if let Entry::Vacant(e) = self.replies.entry(regency) {
            e.insert(HashSet::default());
        }
        self.replies.get_mut(&regency).unwrap().insert(replica);
        self.tmp.extend(requests);
        let quorum = self.get_quorum_status(regency, last_seq);
        if matches!(quorum, Quorum::GreaterThan2F(_)) {
            self.advance();
        }
        Ok(quorum)
    }

    fn get_quorum_status(
        &self, regency: Regency, last_seq: &HashMap<ClientId, Sequence>,
    ) -> Quorum {
        let n_replies = self.replies[&regency].len();
        if n_replies <= self.f {
            return Quorum::NotReached;
        }

        let m_prime = self.build_m_prime(last_seq);
        // Not sure the second condition is actually necessary
        if n_replies > 2 * self.f && self.next > self.current {
            return Quorum::GreaterThan2F(m_prime);
        }
        Quorum::GreaterThanF(m_prime)
    }

    fn build_m_prime(&self, last_seq: &HashMap<ClientId, Sequence>) -> RequestsById {
        self.tmp
            .iter()
            .filter(|r| r.1.0.sequence > last_seq[&r.1.1])
            .map(|e| (*e.0, e.1.clone()))
            .collect()
    }

    fn advance(&mut self) {
        self.current = self.next;
    }

    pub fn end_syncing(&mut self) {
        self.tmp.clear();
        self.state = RegencyState::Stable;
    }

    pub fn next(&self) -> Regency {
        self.next
    }
}
