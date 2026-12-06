use std::{collections::HashMap, hash::Hash};

use network::trust::NodeId;

/// Shorthand for messages grouped by replica ID.
pub(crate) type ByNode<M> = HashMap<NodeId, M>;

/// Gives the ability to assign custom type identifiers to a type.
pub(crate) trait WithId {
    type Identifier: Eq + Hash;

    /// Returns the type identifier associated with this value.
    fn type_id(&self) -> Self::Identifier;
}

/// Buffer for out-of-sync messages received by nodes.
/// Messages are grouped first by their type identifier (see [`WithId`]) and then by their sequence
/// value (e.g. a number). Only one message per sender can be stored under the same type and
/// sequence.
pub(crate) struct MessageBuffer<S: Eq + Hash + PartialOrd, M: WithId> {
    lanes: HashMap<M::Identifier, HashMap<S, ByNode<M>>>,
}

impl<S: Eq + Hash + PartialOrd, M: WithId> MessageBuffer<S, M> {
    /// Creates a new `Buffer`.
    pub(crate) fn new() -> Self {
        Self { lanes: HashMap::default() }
    }

    /// Stores the given message under its type identifier and the given sequence value.
    pub(crate) fn insert(&mut self, seq: S, message: M, sender: NodeId) {
        let lane = self.lanes.entry(message.type_id()).or_default();
        let by_replica = lane.entry(seq).or_default();
        by_replica.insert(sender, message);
    }

    /// Returns all messages buffered under the given sequence and type id if there are any, `None`
    /// otherwise. Returned messages are removed from this buffer.
    pub(crate) fn remove(&mut self, seq: &S, kind: &M::Identifier) -> Option<HashMap<NodeId, M>> {
        if let Some(lane) = self.lanes.get_mut(kind) { lane.remove(seq) } else { None }
    }

    /// Deletes all messages whose seq number is lower than the given one.
    pub(crate) fn erase_until(&mut self, until_exclusive: &S) {
        for lane in self.lanes.values_mut() {
            lane.retain(|seq, _| seq >= until_exclusive);
        }
    }

    /// Returns `true` if this buffer is empty, `false` otherwise.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.lanes.is_empty() || self.lanes.values().all(HashMap::is_empty)
    }
}

#[cfg(test)]
mod tests {
    use network::trust::NodeId;

    use crate::{
        buffer::{MessageBuffer, WithId},
        common::Sequence,
    };

    #[test]
    fn buffer_should_be_empty_on_instantiation() {
        let buf = MessageBuffer::<Sequence, MockMessage>::new();
        assert!(buf.lanes.is_empty());
        assert!(buf.is_empty());
    }

    #[test]
    fn correctly_insert_one_message() {
        const NODE: NodeId = 1;
        const SEQ: Sequence = 1;
        let mut buf = MessageBuffer::<Sequence, MockMessage>::new();

        buf.insert(SEQ, MockMessage::Val("test".into()), NODE);
        assert!(!buf.is_empty());
        assert_eq!(buf.lanes.len(), 1);
        assert_eq!(buf.lanes[&MockId::Val].len(), 1);
        assert_eq!(buf.lanes[&MockId::Val][&SEQ].len(), 1);
        let MockMessage::Val(ref v) = buf.lanes[&MockId::Val][&SEQ][&NODE] else {
            panic!();
        };
        assert_eq!(v, "test");
    }

    #[test]
    fn return_none_if_attempting_to_remove_a_message_from_an_empty_buffer() {
        const SEQ: Sequence = 1;
        let mut buf = MessageBuffer::<Sequence, MockMessage>::new();
        assert!(buf.remove(&SEQ, &MockId::Empty).is_none());
    }

    #[test]
    fn correctly_remove_message_belonging_to_a_certain_seq_and_type_id() {
        const NODE: NodeId = 1;
        const SEQ: Sequence = 1;
        let mut buf = MessageBuffer::<Sequence, MockMessage>::new();

        buf.insert(SEQ, MockMessage::Empty, NODE);
        assert!(buf.remove(&SEQ, &MockId::Empty).is_some());
        assert!(buf.remove(&SEQ, &MockId::Empty).is_none());
    }

    #[test]
    fn messages_of_a_kind_cannot_be_removed_by_passing_a_different_type_id() {
        const NODE: NodeId = 1;
        const SEQ: Sequence = 1;
        let mut buf = MessageBuffer::<Sequence, MockMessage>::new();

        buf.insert(SEQ, MockMessage::Empty, NODE);
        assert!(buf.remove(&SEQ, &MockId::Val).is_none());
        assert!(buf.remove(&SEQ, &MockId::Empty).is_some());
    }

    #[test]
    fn messages_of_a_seq_cannot_be_removed_by_passing_a_different_seq() {
        const NODE: NodeId = 1;
        const SEQ1: Sequence = 1;
        const SEQ2: Sequence = 2;
        let mut buf = MessageBuffer::<Sequence, MockMessage>::new();

        buf.insert(SEQ1, MockMessage::Empty, NODE);
        assert!(buf.remove(&SEQ2, &MockId::Empty).is_none());
        assert!(buf.remove(&SEQ1, &MockId::Empty).is_some());
    }

    #[test]
    fn erase_until_only_removes_messages_with_seq_lower_than_threshold() {
        const NODE: NodeId = 1;
        let mut buf = MessageBuffer::<Sequence, MockMessage>::new();

        (1..=3).for_each(|seq| buf.insert(seq, MockMessage::Empty, NODE));
        buf.erase_until(&2);

        assert!(buf.remove(&1, &MockId::Empty).is_none());
        assert!(buf.remove(&2, &MockId::Empty).is_some());
        assert!(buf.remove(&3, &MockId::Empty).is_some());
    }

    enum MockMessage {
        Val(String),
        Empty,
    }

    #[derive(PartialEq, Eq, Hash)]
    enum MockId {
        Val,
        Empty,
    }

    impl WithId for MockMessage {
        type Identifier = MockId;

        fn type_id(&self) -> Self::Identifier {
            match self {
                MockMessage::Val(_) => MockId::Val,
                MockMessage::Empty => MockId::Empty,
            }
        }
    }
}
