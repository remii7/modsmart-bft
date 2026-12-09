use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{sync::mpsc, task::JoinHandle};

use crate::request::RequestId;

/// Agent that handles request timers and notifies the owning replica whenever a timeout occurs.
/// Replicas may listen to timeout notifications via `rx_first_timeout` (which signals the first
/// timeout of any given request) and `rx_second_timeout` (which signals the second timeout).
pub(crate) struct TimerManager {
    timers: Arc<Mutex<HashMap<RequestId, TimerTask>>>,
    duration: Duration,
    tx_self: mpsc::Sender<Timer>,
    pub rx_timeout: mpsc::Receiver<Timer>,
}

struct TimerTask(JoinHandle<()>);

#[derive(Copy, Clone)]
enum TimerKind {
    First,
    Second,
}

/// Type of timer a [`TimerManager`] can handle.
#[derive(Copy, Clone)]
pub(super) struct Timer {
    id: RequestId,
    kind: TimerKind,
}

impl TimerManager {
    /// Creates a new [`TimerManager`] with the given `buffer_size` for its notification channels
    /// and the given timer duration (which applies to both first and second timers).
    ///
    ///
    /// Spawns an async task that waits for timeouts and notifies the owning replica when any occur.
    pub fn new(buffer_size: usize, duration: Duration) -> Self {
        let timers = Arc::new(Mutex::new(HashMap::default()));
        let timers_ = timers.clone();
        let (tx_self, mut rx_self) = mpsc::channel::<Timer>(buffer_size);
        let (tx_timeout, rx_timeout) = mpsc::channel(buffer_size);

        tokio::spawn(async move {
            while let Some(timeout) = rx_self.recv().await {
                let _ = tx_timeout.send(timeout).await;
                timers_.lock().unwrap().remove(&timeout.id);
                log::info!("Timeout triggered: {timeout}");
            }
        });

        TimerManager { timers, duration, tx_self, rx_timeout }
    }

    /// Starts a timer for the request included in the given [`TimerProtocol`] variant.
    pub fn start(&mut self, timer: Timer) {
        let id = timer.id;
        let tx = self.tx_self.clone();
        if let Entry::Vacant(e) = self.timers.lock().unwrap().entry(id) {
            e.insert(TimerTask::spawn(self.duration, async move {
                let _ = tx.send(timer).await;
            }));
            log::trace!("Started timer: {timer}");
        } else {
            log::warn!("A timer is already active for request {}", hex::encode(id));
        }
    }

    /// Cancels all currently-running timers for the given requests if they haven't already timed
    /// out.
    pub fn cancel_all<'a>(&mut self, ids: impl Iterator<Item = &'a RequestId>) {
        let mut lock = self.timers.lock().unwrap();
        for id in ids {
            if let Some(mut timer) = lock.remove(id) {
                timer.cancel();
            }
        }
    }
}

impl TimerTask {
    pub fn spawn<F: Future + Send + 'static>(duration: Duration, future: F) -> Self {
        TimerTask(tokio::spawn(async move {
            tokio::time::sleep(duration).await;
            future.await;
        }))
    }

    pub fn cancel(&mut self) {
        self.0.abort();
    }
}

impl Timer {
    pub fn first(id: RequestId) -> Self {
        Self { id, kind: TimerKind::First }
    }

    pub fn second(id: RequestId) -> Self {
        Self { id, kind: TimerKind::Second }
    }

    #[inline]
    pub fn id(&self) -> &RequestId {
        &self.id
    }

    #[inline]
    pub fn is_first(&self) -> bool {
        matches!(self.kind, TimerKind::First)
    }

    #[inline]
    pub fn is_second(&self) -> bool {
        matches!(self.kind, TimerKind::Second)
    }
}

impl std::fmt::Display for Timer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (name, id) = match self.kind {
            TimerKind::First => ("first", self.id),
            TimerKind::Second => ("second", self.id),
        };
        write!(f, "{name} ({})", hex::encode(id))
    }
}
