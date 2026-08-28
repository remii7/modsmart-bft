use std::{collections::HashMap, hash::Hash};

use crate::common::NodeId;

/// Shorthand for messages grouped by replica ID.
pub type ByReplica<M> = HashMap<NodeId, M>;

/// Collection of buffered messages that all refer to a given kind [`Self::Kind`] and are grouped
/// by a given sequence type [`Self::Seq`].
pub trait Lane: Default {
    type Message;
    type Seq: Eq + Hash + PartialOrd;
    type Kind: Eq + Hash;

    /// Returns the specific kind the given message belongs to.
    fn of(message: &Self::Message) -> Self::Kind;

    /// Returns the underlying collection of buffered messages.
    fn get(&mut self) -> &mut HashMap<Self::Seq, ByReplica<Self::Message>>;
}

pub trait MessageBuffer<L: Lane> {
    /// Stores the given message under the given sequence and the appropriate lane, depending on the
    /// kind the message is associated to as defined in the [`Lane`] implementation this buffer is
    /// using.
    fn insert(&mut self, seq: L::Seq, message: L::Message, sender: NodeId) {
        let lane = self.lanes().entry(L::of(&message)).or_default();
        let by_replica = lane.get().entry(seq).or_default();
        by_replica.insert(sender, message);
    }

    /// Returns all messages buffered under the given sequence and kind if there are any, `None`
    /// otherwise. Returned messages are removed from this buffer.
    fn remove(&mut self, seq: L::Seq, kind: L::Kind) -> Option<HashMap<NodeId, L::Message>> {
        if let Some(lane) = self.lanes().get_mut(&kind) { lane.get().remove(&seq) } else { None }
    }

    /// Deletes all messages whose seq number is lower than the given one.
    fn erase_until(&mut self, until_exclusive: L::Seq) {
        for lane in self.lanes().values_mut() {
            lane.get().retain(|seq, _| seq >= &until_exclusive);
        }
    }

    /// Returns a mutable reference to all lanes handled by this buffer.
    fn lanes(&mut self) -> &mut HashMap<L::Kind, L>;
}
