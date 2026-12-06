use std::collections::{HashMap, HashSet};

use network::{crypto::signing::Signed, trust::NodeId};
use tokio::sync::mpsc;

use crate::{
    buffer::{ByNode, MessageBuffer, WithId},
    common::{RegencyNumber, derive_f},
    replica::{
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
    buffer: MessageBuffer<RegencyNumber, Synchronization<TProof>>,
    tx_buffered: mpsc::UnboundedSender<ByNode<Synchronization<TProof>>>,
    rx_buffered: mpsc::UnboundedReceiver<ByNode<Synchronization<TProof>>>,
}

/// State of the synchronization phase.
enum State<TProof: DecisionProof> {
    Stable(HashSet<NodeId>),
    SendRecvStop(HashSet<NodeId>),
    RecvStopdata(HashMap<NodeId, Signed<DecisionLog<TProof>>>),
    RecvSync,
}

/// Transition event that occurs when processing synchronization messages. `Nil` means that no
/// transition should be triggered yet.
#[derive(Clone, Copy)]
pub(crate) enum Event {
    Nil,
    StopQuorumGtF,
    StopQuorumGt2F,
    StopDataQuorum,
    SyncQuorum,
}

/// Distinguishes between types of message sub-buffers.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub(crate) enum BufferLane {
    Stop,
    StopData,
    Sync,
}

pub(crate) enum StopQuorumThreshold {
    /// `f+1`
    GreaterThanF,
    /// `2f+1`
    GreaterThan2F,
}

pub(crate) enum StopQuorum {
    /// No Stop quorum reached
    NotReached,
    /// Carries the type of Stop threshold that was reached and what the paper calls `Tmp` (all
    /// requests gathered across every received Stop message)
    Reached(StopQuorumThreshold, RequestsById),
}

pub(crate) enum RegencyError {
    /// Expected value - Received value
    OutOfSync(RegencyNumber, RegencyNumber),
    UnexpectedVariant,
    InvalidLog,
    WrongLeader,
}

/// Only used for the return type of `try_collect_stopdata` because Clippy complains about the
/// complexity of the original type.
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
    #[must_use]
    pub fn new(replica_id: NodeId, n: usize) -> Self {
        let (tx_buffered, rx_buffered) = mpsc::unbounded_channel();
        Self {
            replica_id,
            n,
            f: derive_f(n),
            current: 0,
            next: 0,
            state: State::Stable(HashSet::default()),
            tmp: RequestsById::default(),
            buffer: MessageBuffer::new(),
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
    pub fn is_changing(&self) -> bool {
        !matches!(self.state, State::Stable(_))
    }

    /// Waits for any buffered synchronization messages that were received too early and now need
    /// to be reprocessed by the replica.
    pub(crate) async fn recv_buffered(&mut self) -> Option<ByNode<Synchronization<TProof>>> {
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
    pub(crate) fn try_force_change(&mut self) -> Result<(), ()> {
        self.state = match self.state {
            State::Stable(ref mut votes) => State::SendRecvStop(std::mem::take(votes)),
            State::SendRecvStop(_) => return Err(()),
            State::RecvStopdata(_) | State::RecvSync => State::SendRecvStop(HashSet::default()),
        };
        self.next = self.current + 1;
        self.consume_buffered_messages();
        Ok(())
    }

    /// Makes this Regency transition to a new state depending on the given event. Any early
    /// messages that might have been received are consumed and made accessible via `recv_buffered`.
    pub(crate) fn advance_to_next_state(&mut self, event: Event) {
        self.state = match self.state {
            State::Stable(ref mut votes) if matches!(event, Event::StopQuorumGtF) => {
                self.next = self.current + 1;
                State::SendRecvStop(std::mem::take(votes))
            }
            State::SendRecvStop(_) if matches!(event, Event::StopQuorumGt2F) => {
                self.current = self.next;
                if self.my_id() == self.leader_id() {
                    State::RecvStopdata(HashMap::default())
                } else {
                    State::RecvSync
                }
            }
            State::RecvStopdata(_) if matches!(event, Event::StopDataQuorum) => State::RecvSync,
            State::RecvSync if matches!(event, Event::SyncQuorum) => {
                self.tmp.clear();
                self.buffer.erase_until(&self.current());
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
            State::Stable(_) => self.buffer.remove(&(self.current() + 1), &BufferLane::Stop),
            State::SendRecvStop(_) => None,
            State::RecvStopdata(_) => self.buffer.remove(&self.current(), &BufferLane::StopData),
            State::RecvSync => self.buffer.remove(&self.current(), &BufferLane::Sync),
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
    ) -> StateResult<StopQuorum> {
        let Synchronization::Stop(reg_number, _) = &stop else {
            return Err(RegencyError::UnexpectedVariant);
        };
        let (expected, reg) = (self.current + 1, *reg_number);
        if reg < expected {
            return Err(RegencyError::OutOfSync(expected, reg));
        }
        if reg > expected {
            self.buffer.insert(reg, stop, sender);
            return Err(RegencyError::OutOfSync(expected, reg));
        }

        let quorum = match self.state {
            State::Stable(ref mut votes) | State::SendRecvStop(ref mut votes) => {
                let Synchronization::Stop(_, requests) = stop else { panic!() };
                if !votes.insert(sender) {
                    self.tmp.extend(requests);
                }
                if let Some(threshold) = StopQuorumThreshold::get(votes.len(), self.f) {
                    StopQuorum::Reached(threshold, self.tmp.clone())
                } else {
                    StopQuorum::NotReached
                }
            }
            State::RecvStopdata(_) | State::RecvSync => {
                // If reg == creg + 1, the message is intended for a future regency
                self.buffer.insert(reg, stop, sender);
                return Err(RegencyError::OutOfSync(expected, reg));
            }
        };

        let event = match &quorum {
            StopQuorum::Reached(threshold, _) => match threshold {
                StopQuorumThreshold::GreaterThanF => Event::StopQuorumGtF,
                StopQuorumThreshold::GreaterThan2F => Event::StopQuorumGt2F,
            },
            StopQuorum::NotReached => Event::Nil,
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
        &mut self, stopdata: Synchronization<TProof>, sender: NodeId, is_log_valid: F,
    ) -> StateResult<Option<StopDataByReplica<TProof>>>
    where
        F: Fn(NodeId, &Signed<DecisionLog<TProof>>) -> bool,
    {
        let Synchronization::StopData(reg_number, _) = &stopdata else {
            return Err(RegencyError::UnexpectedVariant);
        };
        // I'm assuming that, at line 24 of algo 3, the value of 'creg' that comes with StopData
        // needs to match with that of the local creg var.
        let (expected, reg) = (self.current, *reg_number);
        if reg < expected {
            return Err(RegencyError::OutOfSync(expected, reg));
        }
        if reg > expected {
            self.buffer.insert(reg, stopdata, sender);
            return Err(RegencyError::OutOfSync(expected, reg));
        }

        let Synchronization::StopData(_, log) = stopdata else { panic!() };
        let res = match self.state {
            State::RecvStopdata(ref mut logs_by_replica) => {
                if !(log.data().has_no_gaps() && is_log_valid(sender, &log)) {
                    return Err(RegencyError::InvalidLog);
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

        let event = if res.is_some() { Event::StopDataQuorum } else { Event::Nil };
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
        &mut self, sync: Synchronization<TProof>, sender: NodeId, is_log_valid: F,
    ) -> StateResult<Option<Signed<DecisionLog<TProof>>>>
    where
        F: Fn(NodeId, &Signed<DecisionLog<TProof>>) -> bool,
    {
        let Synchronization::Sync(reg_number, _) = &sync else {
            return Err(RegencyError::UnexpectedVariant);
        };
        let (expected, reg) = (self.current, *reg_number);
        if reg < expected {
            return Err(RegencyError::OutOfSync(expected, reg));
        }
        if reg > expected {
            self.buffer.insert(reg, sync, sender);
            return Err(RegencyError::OutOfSync(expected, reg));
        }
        if sender != self.leader_id() {
            return Err(RegencyError::WrongLeader);
        }

        let Synchronization::Sync(_, logs) = sync else { panic!() };
        let res = match self.state {
            State::RecvSync => {
                let valid: Vec<_> = logs
                    .into_iter()
                    .filter(|(from, l)| l.data().has_no_gaps() && is_log_valid(*from, l))
                    .map(|(_, l)| l)
                    .collect();
                if valid.len() >= self.n - self.f {
                    valid.into_iter().max_by_key(|l| l.data().len())
                } else {
                    None
                }
            }
            _ => None,
        };

        let event = if res.is_some() { Event::SyncQuorum } else { Event::Nil };
        Ok((res, event))
    }
}

/// Wrapper for a Result type that also contains a state transition event.
pub(crate) type StateResult<V> = Result<(V, Event), RegencyError>;

impl<P: DecisionProof> WithId for Synchronization<P> {
    type Identifier = BufferLane;

    fn type_id(&self) -> Self::Identifier {
        match self {
            Synchronization::Stop(_, _) => Self::Identifier::Stop,
            Synchronization::StopData(_, _) => Self::Identifier::StopData,
            Synchronization::Sync(_, _) => Self::Identifier::Sync,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use network::{
        crypto::{keygen, signing::Signed},
        trust::NodeId,
    };

    use crate::{
        common::RegencyNumber,
        replica::{
            logs::{DecisionLog, RequestsById},
            message::Synchronization,
            regency::{BufferLane, Event, Regency, RegencyError, State},
            vpconsensus::test::MockProof,
        },
    };

    const DEFAULT_ID: NodeId = 0;
    const FUTURE_LEADER_ID: NodeId = 1;
    const DEFAULT_N: usize = 4;

    #[test]
    fn initial_state_should_be_stable() {
        let regency = Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N);
        assert!(matches!(regency.state, State::Stable(_)));
    }

    #[test]
    fn stable_to_send_recv_stop_with_events() {
        let mut regency = Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N);
        // Unexpected events should not trigger transitions
        for unexpected in
            [Event::Nil, Event::StopQuorumGt2F, Event::StopDataQuorum, Event::SyncQuorum]
        {
            regency.advance_to_next_state(unexpected);
            assert!(matches!(regency.state, State::Stable(_)));
        }
        regency.advance_to_next_state(Event::StopQuorumGtF);
        assert!(matches!(regency.state, State::SendRecvStop(_)));
    }

    #[test]
    fn send_recv_stop_to_recv_stopdata_with_events() {
        // ID 1 so that it becomes the new leader upon transitioning from SendRecvStop
        let mut regency = Regency::<MockProof>::new(FUTURE_LEADER_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        for unexpected in
            [Event::Nil, Event::StopQuorumGtF, Event::StopDataQuorum, Event::SyncQuorum]
        {
            regency.advance_to_next_state(unexpected);
            assert!(matches!(regency.state, State::SendRecvStop(_)));
        }
        regency.advance_to_next_state(Event::StopQuorumGt2F);
        assert!(matches!(regency.state, State::RecvStopdata(_)));
    }

    #[test]
    fn send_recv_stop_to_recv_sync_with_events() {
        let mut regency = Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        for unexpected in
            [Event::Nil, Event::StopQuorumGtF, Event::StopDataQuorum, Event::SyncQuorum]
        {
            regency.advance_to_next_state(unexpected);
            assert!(matches!(regency.state, State::SendRecvStop(_)));
        }
        regency.advance_to_next_state(Event::StopQuorumGt2F);
        assert!(matches!(regency.state, State::RecvSync));
    }

    #[test]
    fn recv_stopdata_to_recv_sync_with_events() {
        let mut regency = Regency::<MockProof>::new(FUTURE_LEADER_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        regency.advance_to_next_state(Event::StopQuorumGt2F);
        for unexpected in
            [Event::Nil, Event::StopQuorumGtF, Event::StopQuorumGt2F, Event::SyncQuorum]
        {
            regency.advance_to_next_state(unexpected);
            assert!(matches!(regency.state, State::RecvStopdata(_)));
        }
        regency.advance_to_next_state(Event::StopDataQuorum);
        assert!(matches!(regency.state, State::RecvSync));
    }

    #[test]
    fn report_whether_synchronization_is_occurring() {
        let mut regency = Regency::<MockProof>::new(FUTURE_LEADER_ID, DEFAULT_N);
        assert!(!regency.is_changing());
        for event in [Event::StopQuorumGtF, Event::StopQuorumGt2F, Event::StopDataQuorum] {
            regency.advance_to_next_state(event);
            assert!(regency.is_changing());
        }
        for event in [Event::SyncQuorum, Event::Nil] {
            regency.advance_to_next_state(event);
            assert!(!regency.is_changing());
        }
    }

    #[test]
    fn forcibly_start_or_restart_the_synchronization_process() {
        let mut regency = Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N);
        assert!(regency.try_force_change().is_ok());
        assert!(matches!(regency.state, State::SendRecvStop(_)));
        // SendRecvStop to Stable is not allowed
        assert!(regency.try_force_change().is_err());

        regency.advance_to_next_state(Event::StopQuorumGt2F);
        assert!(matches!(regency.state, State::RecvSync));
        assert!(regency.try_force_change().is_ok());
        assert!(matches!(regency.state, State::SendRecvStop(_)));
    }

    #[test]
    fn ignore_or_buffer_stop_messages() {
        // Stable
        ignore_or_buffer_stop(Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N));
        // SendRecvStop
        let mut regency = Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        ignore_or_buffer_stop(regency);
        // RecvStopdata
        let mut regency = Regency::<MockProof>::new(FUTURE_LEADER_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        regency.advance_to_next_state(Event::StopQuorumGt2F);
        ignore_or_buffer_stop(regency);
        // RecvSync
        let mut regency = Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        regency.advance_to_next_state(Event::StopQuorumGt2F);
        ignore_or_buffer_stop(regency);
    }

    fn ignore_or_buffer_stop(mut regency: Regency<MockProof>) {
        let seq = 0;
        let late_stop = Synchronization::<MockProof>::Stop(0, RequestsById::default());
        let res = regency.try_gather_stop(late_stop, FUTURE_LEADER_ID);
        assert!(matches!(res, Err(RegencyError::OutOfSync(_, _))));
        assert!(regency.buffer.remove(&seq, &BufferLane::Stop).is_none());

        let seq = 2;
        let early_stop = Synchronization::<MockProof>::Stop(seq, RequestsById::default());
        let res = regency.try_gather_stop(early_stop, FUTURE_LEADER_ID);
        assert!(matches!(res, Err(RegencyError::OutOfSync(_, _))));
        match regency.buffer.remove(&seq, &BufferLane::Stop) {
            Some(by_replica) => {
                assert!(matches!(by_replica[&FUTURE_LEADER_ID], Synchronization::Stop(_, _)));
            }
            None => panic!("Message was not buffered"),
        }
    }

    #[test]
    fn ignore_or_buffer_stopdata_messages() {
        let mut regency = Regency::<MockProof>::new(FUTURE_LEADER_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        regency.advance_to_next_state(Event::StopQuorumGt2F);

        let seq = 0;
        let signed_log = Signed::new(DecisionLog::default(), keygen::empty_signature());
        let late_stopdata = Synchronization::<MockProof>::StopData(seq, signed_log.clone());
        let res = regency.try_gather_stopdata(late_stopdata, DEFAULT_ID, |_, _| true);
        assert!(matches!(res, Err(RegencyError::OutOfSync(_, _))));
        assert!(regency.buffer.remove(&seq, &BufferLane::StopData).is_none());

        let seq = 2;
        let early_stopdata = Synchronization::<MockProof>::StopData(seq, signed_log);
        let res = regency.try_gather_stopdata(early_stopdata, DEFAULT_ID, |_, _| true);
        assert!(matches!(res, Err(RegencyError::OutOfSync(_, _))));
        match regency.buffer.remove(&seq, &BufferLane::StopData) {
            Some(by_replica) => {
                assert!(matches!(by_replica[&DEFAULT_ID], Synchronization::StopData(_, _)));
            }
            None => panic!("Message was not buffered"),
        }
    }

    #[test]
    fn ignore_or_buffer_sync_messages() {
        let mut regency = Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        regency.advance_to_next_state(Event::StopQuorumGt2F);

        let signed_log = Signed::new(DecisionLog::default(), keygen::empty_signature());
        let logs = HashMap::from([(FUTURE_LEADER_ID, signed_log)]);

        let seq = 0;
        let late_sync = Synchronization::<MockProof>::Sync(seq, logs.clone());
        let res = regency.try_gather_sync(late_sync, FUTURE_LEADER_ID, |_, _| true);
        assert!(matches!(res, Err(RegencyError::OutOfSync(_, _))));
        assert!(regency.buffer.remove(&seq, &BufferLane::Sync).is_none());

        let seq = 2;
        let early_sync = Synchronization::<MockProof>::Sync(seq, logs);
        let res = regency.try_gather_sync(early_sync, FUTURE_LEADER_ID, |_, _| true);
        assert!(matches!(res, Err(RegencyError::OutOfSync(_, _))));
        match regency.buffer.remove(&seq, &BufferLane::Sync) {
            Some(by_replica) => {
                assert!(matches!(by_replica[&FUTURE_LEADER_ID], Synchronization::Sync(_, _)));
            }
            None => panic!("Message was not buffered"),
        }
    }

    #[test]
    fn erase_old_buffered_messages_upon_completing_sync() {
        const CURRENT: RegencyNumber = 5;
        const OLD: RegencyNumber = 3;
        let mut regency = Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N);
        regency.current = CURRENT;
        regency.next = regency.current;
        regency.buffer.insert(
            OLD,
            Synchronization::<MockProof>::Stop(OLD + 1, HashMap::default()),
            0,
        );

        regency.advance_to_next_state(Event::StopQuorumGtF);
        regency.advance_to_next_state(Event::StopQuorumGt2F);
        assert!(!regency.buffer.is_empty());
        regency.advance_to_next_state(Event::SyncQuorum);
        assert!(regency.buffer.is_empty());
    }

    #[test]
    fn sync_quorum_only_counts_logs_that_pass_the_signature_check() {
        let mut regency = Regency::<MockProof>::new(DEFAULT_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        regency.advance_to_next_state(Event::StopQuorumGt2F);

        let log = Signed::new(DecisionLog::default(), keygen::empty_signature());
        let make_sync = |reg| {
            let logs: HashMap<_, _> = (0..3).map(|i| (i, log.clone())).collect();
            Synchronization::<MockProof>::Sync(reg, logs)
        };
        let reg = regency.current();

        let res = regency.try_gather_sync(make_sync(reg), FUTURE_LEADER_ID, |from, _| from == 0);
        assert!(matches!(res, Ok((None, Event::Nil))));

        let res = regency.try_gather_sync(make_sync(reg), FUTURE_LEADER_ID, |_, _| true);
        assert!(matches!(res, Ok((Some(_), Event::SyncQuorum))));
    }

    #[test]
    fn reject_stopdata_if_log_signature_is_invalid() {
        let mut regency = Regency::<MockProof>::new(FUTURE_LEADER_ID, DEFAULT_N);
        regency.advance_to_next_state(Event::StopQuorumGtF);
        regency.advance_to_next_state(Event::StopQuorumGt2F);

        let log = Signed::new(DecisionLog::default(), keygen::empty_signature());
        let msg = Synchronization::<MockProof>::StopData(regency.current(), log);
        let res = regency.try_gather_stopdata(msg, DEFAULT_ID, |_, _| false);
        assert!(matches!(res, Err(RegencyError::InvalidLog)));
    }
}
