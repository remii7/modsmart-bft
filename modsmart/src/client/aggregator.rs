use std::collections::{HashMap, HashSet};

use tokio::sync::mpsc;

use crate::{
    common::{NodeId, Sequence},
    request::Reply,
    state::CommandResult,
};

type VotesByResult = HashMap<CommandResult, usize>;

/// Keeps track of requests sent by the client and asynchronously gathers f+1 identical replies for
/// each of them.
pub(crate) struct Aggregator {
    tx_command: mpsc::UnboundedSender<AggregatorProtocol>,
}

pub(crate) enum AggregatorProtocol {
    Track(Sequence),
    Process(Reply),
}

struct AggregatorActor {
    threshold: usize,
    replies: HashMap<Sequence, VotesByResult>,
    already_voted: HashMap<Sequence, HashSet<NodeId>>,
    rx_command: mpsc::UnboundedReceiver<AggregatorProtocol>,
    tx_reply: mpsc::UnboundedSender<(Sequence, CommandResult)>,
}

impl Aggregator {
    /// Creates a new [`Aggregator`] with the given reply threshold (which should always equal f+1)
    /// and sender channel through which it will send the result of any resolved requests to the
    /// client.
    pub(crate) fn new(
        threshold: usize, tx_reply: mpsc::UnboundedSender<(Sequence, CommandResult)>,
    ) -> Self {
        let (tx_command, rx_command) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            AggregatorActor::new(threshold, rx_command, tx_reply).run().await;
        });
        Self { tx_command }
    }

    /// Starts keeping track of a request identified by the given sequence number. Tracking will
    /// stop once f+1 identical replies have been gathered.
    pub(crate) fn track(&self, sequence: Sequence) {
        let tx = self.tx_command.clone();
        let _ = tx.send(AggregatorProtocol::Track(sequence));
    }

    /// Processes the given reply
    pub(crate) fn process(&self, reply: Reply) {
        let tx = self.tx_command.clone();
        let _ = tx.send(AggregatorProtocol::Process(reply));
    }
}

impl AggregatorActor {
    fn new(
        threshold: usize, rx_command: mpsc::UnboundedReceiver<AggregatorProtocol>,
        tx_reply: mpsc::UnboundedSender<(Sequence, CommandResult)>,
    ) -> Self {
        Self {
            threshold,
            rx_command,
            replies: HashMap::default(),
            already_voted: HashMap::default(),
            tx_reply,
        }
    }

    async fn run(&mut self) {
        while let Some(command) = self.rx_command.recv().await {
            match command {
                AggregatorProtocol::Track(sequence) => self.track(sequence),
                AggregatorProtocol::Process(reply) => self.process(reply),
            }
        }
    }

    fn track(&mut self, sequence: Sequence) {
        if self.is_tracking(sequence) {
            log::error!("Sequence {sequence} is already being tracked! Possible bug");
            return;
        }
        self.replies.insert(sequence, HashMap::default());
        self.already_voted.insert(sequence, HashSet::default());
    }

    fn process(&mut self, reply: Reply) {
        let (replica_id, sequence) = *reply.id();
        if !self.is_tracking(sequence) {
            log::debug!("Discarded reply with untracked sequence number ({sequence})");
            return;
        }
        let sequence_votes = self.already_voted.get_mut(&sequence).unwrap();
        if !sequence_votes.insert(replica_id) {
            log::debug!("Discarded duplicate reply from r{replica_id} (seq {sequence})");
            return;
        }

        log::info!("New reply from r{replica_id} (seq {sequence})");

        let result = reply.into_result();
        let replies = self.replies.get_mut(&sequence).unwrap();
        if let Some(v) = replies.get(&result) {
            if v + 1 == self.threshold {
                self.stop_tracking(sequence);
                let _ = self.tx_reply.send((sequence, result));
            } else {
                replies.insert(result, v + 1);
            }
        } else {
            replies.insert(result, 1);
        }
    }

    fn is_tracking(&self, sequence: Sequence) -> bool {
        self.replies.contains_key(&sequence)
    }

    fn stop_tracking(&mut self, sequence: Sequence) {
        self.replies.remove(&sequence);
        self.already_voted.remove(&sequence);
    }
}
