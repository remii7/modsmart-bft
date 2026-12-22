use std::collections::{HashMap, HashSet};

use network::trust::NodeId;
use tokio::sync::{mpsc, oneshot};

use crate::{common::Sequence, request::Reply, state::CommandResult};

/// Keeps track of requests sent by the client and asynchronously gathers f+1 identical replies for
/// each of them.
pub(crate) struct Aggregator {
    tx_command: mpsc::UnboundedSender<AggregatorProtocol>,
}

enum AggregatorProtocol {
    Track(Sequence, oneshot::Sender<CommandResult>),
    Cancel(Sequence),
    Process(Reply),
}

type VotesByResult = HashMap<CommandResult, usize>;

struct AggregatorActor {
    threshold: usize,
    replies: HashMap<Sequence, VotesByResult>,
    already_voted: HashMap<Sequence, HashSet<NodeId>>,
    result_channels: HashMap<Sequence, oneshot::Sender<CommandResult>>,
    rx_command: mpsc::UnboundedReceiver<AggregatorProtocol>,
}

impl Aggregator {
    /// Creates a new [`Aggregator`] with the given reply threshold (which should always equal f+1)
    /// and sender channel through which it will send the result of any resolved requests to the
    /// client.
    pub(crate) fn new(threshold: usize) -> Self {
        let (tx_command, rx_command) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            AggregatorActor::new(threshold, rx_command).run().await;
        });
        Self { tx_command }
    }

    /// Starts keeping track of a request identified by the given sequence number. Tracking will
    /// stop once f+1 identical replies have been gathered.
    pub(crate) fn track(&self, sequence: Sequence) -> oneshot::Receiver<CommandResult> {
        let (tx, rx) = oneshot::channel();
        let _ = self.tx_command.send(AggregatorProtocol::Track(sequence, tx));
        rx
    }

    /// Stops listening for replies to the request corresponding to the given sequence number.
    pub(crate) fn cancel(&self, seq: Sequence) {
        let _ = self.tx_command.send(AggregatorProtocol::Cancel(seq));
    }

    /// Processes the given reply
    pub(crate) fn process(&self, reply: Reply) {
        let _ = self.tx_command.send(AggregatorProtocol::Process(reply));
    }
}

impl AggregatorActor {
    fn new(threshold: usize, rx_command: mpsc::UnboundedReceiver<AggregatorProtocol>) -> Self {
        Self {
            threshold,
            rx_command,
            replies: HashMap::default(),
            already_voted: HashMap::default(),
            result_channels: HashMap::default(),
        }
    }

    async fn run(&mut self) {
        while let Some(command) = self.rx_command.recv().await {
            match command {
                AggregatorProtocol::Track(sequence, tx) => self.track(sequence, tx),
                AggregatorProtocol::Cancel(sequence) => {
                    self.stop_tracking(sequence);
                    self.result_channels.remove(&sequence);
                }
                AggregatorProtocol::Process(reply) => self.process(reply),
            }
        }
    }

    fn track(&mut self, sequence: Sequence, tx: oneshot::Sender<CommandResult>) {
        if self.is_tracking(sequence) {
            log::error!("Sequence {sequence} is already being tracked! Possible bug");
            return;
        }
        self.replies.insert(sequence, HashMap::default());
        self.already_voted.insert(sequence, HashSet::default());
        self.result_channels.insert(sequence, tx);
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

        log::debug!("New reply from r{replica_id} (seq {sequence})");

        let result = reply.into_result();
        let replies = self.replies.get_mut(&sequence).unwrap();
        let v = *replies.get(&result).unwrap_or(&0);
        if v + 1 == self.threshold {
            self.stop_tracking(sequence);
            let tx = self.result_channels.remove(&sequence).unwrap();
            let _ = tx.send(result);
        } else {
            replies.insert(result, v + 1);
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
