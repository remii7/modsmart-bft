use std::collections::{HashMap, HashSet};

use network::crypto::signing::Signed;
use tokio::sync::mpsc;

use crate::{
    common::{NodeId, RegencyNumber, derive_f},
    replica::{
        buffer::{ByReplica, Lane, MessageBuffer},
        logs::{DecisionLog, RequestsById},
        message::Synchronization,
        vpconsensus::DecisionProof,
    },
};

/// Provides info about the current regency and handles part of the synchronization phase by
/// keeping track of the number of `Stop`, `StopData` and `Sync` messages received. Out of order
/// messages might be buffered for later use if they refer to a regency number higher than current.
pub struct Regency<TProof: DecisionProof> {
    replica_id: NodeId,
    n: usize,
    f: usize,
    current: RegencyNumber, // creg
    next: RegencyNumber,    // nreg
    state: State<TProof>,
    tmp: RequestsById,
    buffer: Buffer<TProof>,
    tx_buffered: mpsc::UnboundedSender<ByReplica<Synchronization<TProof>>>,
    rx_buffered: mpsc::UnboundedReceiver<ByReplica<Synchronization<TProof>>>,
}

/// State of the synchronization phase.
enum State<TProof: DecisionProof> {
    Stable(HashSet<NodeId>),
    SendRecvStop(HashSet<NodeId>),
    RecvStopdata(HashMap<NodeId, Signed<DecisionLog<TProof>>>),
    RecvSync,
}

#[derive(Clone, Copy)]
pub(crate) enum Transition {
    Nil,
    StopQuorumGtF,
    StopQuorumGt2F,
    StopDataQuorum,
    SyncQuorum,
}

/// Buffer for storing early synchronization messages.
pub(crate) struct Buffer<P: DecisionProof> {
    lanes: HashMap<LaneType, RegLane<P>>,
}

#[derive(Clone, Copy, Eq, PartialEq, Hash)]
enum LaneType {
    Stop,
    StopData,
    Sync,
}

#[derive(Default)]
struct RegLane<P: DecisionProof> {
    map: HashMap<RegencyNumber, ByReplica<Synchronization<P>>>,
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
    NotAStopMessage,
    AlreadyPastStop,
}

pub(crate) enum StopDataError {
    OutOfSync(RegencyNumber),
    NotAStopDataMessage,
    InvalidLog,
}

pub(crate) enum SyncError {
    OutOfSync(RegencyNumber),
    NotASyncMessage,
    WrongLeader,
}

// Only used for the return type of try_collect_stopdata because Clippy complains about the
// complexity of the original type.
pub(crate) type StopDataByReplica<P> = HashMap<NodeId, Signed<DecisionLog<P>>>;

impl StopQuorumThreshold {
    fn get(votes: usize, f: usize) -> Option<Self> {
        if votes > 2 * f {
            Some(StopQuorumThreshold::GreaterThan2F)
        } else if votes > f {
            Some(StopQuorumThreshold::GreaterThanF)
        } else {
            None
        }
    }
}

impl<TProof: DecisionProof> Regency<TProof> {
    /// Creates a new [`Regency`] for a replica with the given replica ID and total number of
    /// replicas.
    pub(crate) fn new(replica_id: NodeId, n: usize) -> Self {
        let (tx_buffered, rx_buffered) = mpsc::unbounded_channel();
        Self {
            replica_id,
            n,
            f: derive_f(n),
            current: 0,
            next: 0,
            state: State::Stable(HashSet::default()),
            tmp: HashMap::default(),
            buffer: Buffer::new(),
            tx_buffered,
            rx_buffered,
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
    pub fn leader_id(&self) -> NodeId {
        crate::common::select_leader(self.current, self.n)
    }

    /// Returns `true` if the synchronization phase is in progress, `false` otherwise.
    #[must_use]
    pub fn changing(&self) -> bool {
        !matches!(self.state, State::Stable(_))
    }

    /// Waits for any buffered synchronization messages that were received too early and now need
    /// to be reprocessed by the replica.
    pub(crate) async fn recv_buffered(&mut self) -> Option<ByReplica<Synchronization<TProof>>> {
        self.rx_buffered.recv().await
    }

    /// Forces the start of a new regency change. If synchronization is already ongoing, it skips
    /// to the next regency number and restarts the process, which might happen if the new leader
    /// is faulty.
    ///
    /// It differs from `advance_to_next_state` in that it doesn't clear the Tmp set and doesn't
    /// trigger a transition if the current Stop quorum is `> f + 1` but `< 2f + 1`.
    ///
    /// # Errors
    ///
    /// This function will return an error if the current Stop quorum is `> f + 1` but `< 2f + 1`.
    pub(crate) fn try_trigger_change(&mut self) -> Result<(), ()> {
        self.state = match self.state {
            State::Stable(ref mut votes) => State::SendRecvStop(std::mem::take(votes)),
            State::SendRecvStop(_) => return Err(()),
            State::RecvStopdata(_) | State::RecvSync => State::SendRecvStop(HashSet::default()),
        };
        self.next = self.current + 1;
        self.consume_buffered_messages();
        Ok(())
    }

    /// Makes this Regency transition to a new state depending on the given event.
    pub(crate) fn advance_to_next_state(&mut self, event: Transition) {
        self.state = match self.state {
            State::Stable(ref mut votes) if matches!(event, Transition::StopQuorumGtF) => {
                self.next = self.current + 1;
                State::SendRecvStop(std::mem::take(votes))
            }
            State::SendRecvStop(_) if matches!(event, Transition::StopQuorumGt2F) => {
                self.current = self.next;
                if self.my_id() == self.leader_id() {
                    State::RecvStopdata(HashMap::default())
                } else {
                    State::RecvSync
                }
            }
            State::RecvStopdata(_) if matches!(event, Transition::StopDataQuorum) => {
                State::RecvSync
            }
            State::RecvSync if matches!(event, Transition::SyncQuorum) => {
                self.tmp.clear();
                State::Stable(HashSet::default())
            }
            _ => return,
        };
        self.consume_buffered_messages();
    }

    /// Removes any buffered messages with the proper regency number and forwards them to the
    /// replica.
    fn consume_buffered_messages(&mut self) {
        let consumed = match self.state {
            State::Stable(_) => self.buffer.consume(self.current() + 1, LaneType::Stop),
            State::SendRecvStop(_) => None,
            State::RecvStopdata(_) => self.buffer.consume(self.current(), LaneType::StopData),
            State::RecvSync => self.buffer.consume(self.current(), LaneType::Sync),
        };
        if let Some(messages) = consumed {
            let _ = self.tx_buffered.send(messages);
        }
    }

    /// Counts the given message towards the `Stop` quorum if this is the first `Stop` sent by the
    /// given replica for the current regency number, or buffers the message if it refers to a
    /// regency higher than current.
    /// Returns a `StopQuorum` containing `Tmp` if either the `f + 1` or the `2f + 1` quorum
    /// thresholds have been reached, otherwise returns `StopQuorum::NotReached`.
    ///
    /// # Errors
    ///
    /// This function will return an error if the given `ReplicaMessage` is not `Stop`, the regency
    /// number is lower or higher than expected, or the final Stop quorum has already been reached.
    pub(crate) fn try_gather_stop(
        &mut self, stop: Synchronization<TProof>, sender: NodeId,
    ) -> StateResult<StopQuorum, StopError> {
        let Synchronization::Stop(reg_number, _) = &stop else {
            return Err(StopError::NotAStopMessage);
        };
        let expected = self.current + 1;
        if *reg_number < expected {
            return Err(StopError::OutOfSync(expected));
        }
        if *reg_number > expected {
            self.buffer.store(*reg_number, stop, sender);
            return Err(StopError::OutOfSync(expected));
        }

        let quorum = match self.state {
            State::Stable(ref mut votes) | State::SendRecvStop(ref mut votes) => {
                let Synchronization::Stop(_, requests) = stop else { panic!() };
                votes.insert(sender);
                self.tmp.extend(requests);
                if let Some(threshold) = StopQuorumThreshold::get(votes.len(), self.f) {
                    StopQuorum::Reached(threshold, self.tmp.clone())
                } else {
                    StopQuorum::NotReached
                }
            }
            State::RecvStopdata(_) | State::RecvSync => {
                // If reg == creg + 1, it's intended for a future regency
                self.buffer.store(*reg_number, stop, sender);
                return Err(StopError::AlreadyPastStop);
            }
        };

        let event = match &quorum {
            StopQuorum::Reached(threshold, _) => match threshold {
                StopQuorumThreshold::GreaterThanF => Transition::StopQuorumGtF,
                StopQuorumThreshold::GreaterThan2F => Transition::StopQuorumGt2F,
            },
            StopQuorum::NotReached => Transition::Nil,
        };
        Ok((quorum, event))
    }

    /// Counts the given message towards the `StopData` quorum if this is the first `StopData` sent
    /// by the given replica for the current regency number, or buffers the message if it refers to
    /// a regency higher than current.
    /// Returns all valid `|R| - f` logs that were gathered by this replica if the quorum has been
    /// reached, `None` otherwise.
    ///
    /// # Errors
    ///
    /// This function will return an error if the given `ReplicaMessage` is not `StopData` or the
    /// regency number is lower or higher than expected.
    pub(crate) fn try_gather_stopdata<F>(
        &mut self, stopdata: Synchronization<TProof>, sender: NodeId, verify: F,
    ) -> StateResult<Option<StopDataByReplica<TProof>>, StopDataError>
    where
        F: Fn(&TProof) -> bool,
    {
        let Synchronization::StopData(reg_number, _) = &stopdata else {
            return Err(StopDataError::NotAStopDataMessage);
        };
        // I'm assuming that, at line 24 of algo 3, the value of 'creg' that comes with StopData
        // needs to match with that of the local creg var.
        let expected = self.current;
        if *reg_number < expected {
            return Err(StopDataError::OutOfSync(expected));
        }
        if *reg_number > expected {
            self.buffer.store(*reg_number, stopdata, sender);
            return Err(StopDataError::OutOfSync(expected));
        }

        let Synchronization::StopData(_, log) = stopdata else { panic!() };
        let res = match self.state {
            State::RecvStopdata(ref mut logs_by_replica) => {
                if !(log.data().has_no_gaps() && log.data().all_valid(&verify)) {
                    return Err(StopDataError::InvalidLog);
                }
                logs_by_replica.insert(sender, log);
                if logs_by_replica.len() >= self.n - self.f {
                    Some(std::mem::take(logs_by_replica))
                } else {
                    None
                }
            }
            _ => None,
        };

        let event = if res.is_some() { Transition::StopDataQuorum } else { Transition::Nil };
        Ok((res, event))
    }

    /// Checks whether the logs in the given Sync message sent by the new leader are valid, or
    /// buffers the message if it refers to a regency higher than current.
    /// Returns the largest log if a quorum of '|R| - f' valid logs has been reached, `None`
    /// otherwise.
    ///
    /// # Errors
    ///
    /// Will return an error if the given `ReplicaMessage` is not `Sync`, the regency number is
    /// lower or higher than expected, or the replica that sent this message is not the expected
    /// leader for the current regency.
    pub(crate) fn try_gather_sync<F>(
        &mut self, sync: Synchronization<TProof>, sender: NodeId, verify: F,
    ) -> StateResult<Option<Signed<DecisionLog<TProof>>>, SyncError>
    where
        F: Fn(&TProof) -> bool,
    {
        let Synchronization::Sync(reg_number, _) = &sync else {
            return Err(SyncError::NotASyncMessage);
        };
        let expected = self.current;
        if *reg_number < expected {
            return Err(SyncError::OutOfSync(expected));
        }
        if *reg_number > expected {
            self.buffer.store(*reg_number, sync, sender);
            return Err(SyncError::OutOfSync(expected));
        }
        if sender != self.leader_id() {
            return Err(SyncError::WrongLeader);
        }

        let Synchronization::Sync(_, logs) = sync else { panic!() };
        let res = match self.state {
            State::RecvSync => {
                let valid: Vec<_> = logs
                    .into_values()
                    .filter(|l| l.data().has_no_gaps() && l.data().all_valid(&verify))
                    .collect();
                if valid.len() >= self.n - self.f {
                    valid.into_iter().max_by_key(|l| l.data().len())
                } else {
                    None
                }
            }
            _ => None,
        };

        let event = if res.is_some() { Transition::SyncQuorum } else { Transition::Nil };
        Ok((res, event))
    }
}

/// Wrapper for a Result type that also contains a state transition event.
pub(crate) type StateResult<V, E> = Result<(V, Transition), E>;

impl<P: DecisionProof> Lane for RegLane<P> {
    type Message = Synchronization<P>;
    type Seq = RegencyNumber;
    type Kind = LaneType;

    fn of(message: &Self::Message) -> Self::Kind {
        match message {
            Synchronization::Stop(_, _) => Self::Kind::Stop,
            Synchronization::StopData(_, _) => Self::Kind::StopData,
            Synchronization::Sync(_, _) => Self::Kind::Sync,
        }
    }

    fn get(&mut self) -> &mut HashMap<Self::Seq, ByReplica<Self::Message>> {
        &mut self.map
    }
}

impl<P: DecisionProof> Buffer<P> {
    pub(crate) fn new() -> Self {
        Self { lanes: HashMap::default() }
    }
}

impl<P: DecisionProof> MessageBuffer<RegLane<P>> for Buffer<P> {
    fn lanes(&mut self) -> &mut HashMap<<RegLane<P> as Lane>::Kind, RegLane<P>> {
        &mut self.lanes
    }
}
