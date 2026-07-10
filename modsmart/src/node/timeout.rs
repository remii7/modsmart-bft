use std::{
    collections::{HashMap, hash_map::Entry},
    sync::Arc,
    time::Duration,
};

use tokio::{
    sync::{Mutex, mpsc},
    task::JoinHandle,
};

use crate::types::RequestId;

enum TimeoutProtocol {
    FirstTimeout(RequestId),
    SecondTimeout(RequestId),
}

/// Agent that handles request timers and notifies the owning replica whenever a timeout occurs.
/// Replicas may listen to timeout notifications via `rx_first_timeout` (which signals the first
/// timeout of any given request) and `rx_second_timeout` (which signals the second timeout).
pub(crate) struct TimeoutManager {
    pub rx_first_timeout: mpsc::Receiver<RequestId>,
    pub rx_second_timeout: mpsc::Receiver<RequestId>,
    timers: Arc<Mutex<HashMap<RequestId, Timer>>>,
    tx_self: mpsc::Sender<TimeoutProtocol>,
    duration: Duration,
}

impl TimeoutManager {
    /// Creates a new [`TimeoutManager`] with the given `buffer_size` for its notification channels
    /// and the given timer duration (which applies to both first and second timers).
    ///
    /// Spawns an async task that waits for timeouts and notifies the owning replica when any occur.
    pub fn new(buffer_size: usize, duration: Duration) -> Self {
        let timers = Arc::new(Mutex::new(HashMap::default()));
        let timers_ = timers.clone();
        let (tx_self, mut rx_self) = mpsc::channel(buffer_size);
        let (tx_first_timeout, rx_first_timeout) = mpsc::channel(buffer_size);
        let (tx_second_timeout, rx_second_timeout) = mpsc::channel(buffer_size);

        tokio::spawn(async move {
            while let Some(msg) = rx_self.recv().await {
                match msg {
                    TimeoutProtocol::FirstTimeout(id) => {
                        let _ = tx_first_timeout.send(id).await;
                        timers_.lock().await.remove(&id);
                        log::info!("Triggered first timeout for {id:?}");
                    }
                    TimeoutProtocol::SecondTimeout(id) => {
                        let _ = tx_second_timeout.send(id).await;
                        timers_.lock().await.remove(&id);
                        log::info!("Triggered second timeout for {id:?}");
                    }
                }
            }
        });

        TimeoutManager { rx_first_timeout, rx_second_timeout, timers, tx_self, duration }
    }

    /// Starts the first timer for the given request. Does not keep track of any past timeouts.
    pub async fn start_first(&mut self, id: RequestId) {
        let tx = self.tx_self.clone();
        self.start(id, async move {
            let _ = tx.send(TimeoutProtocol::FirstTimeout(id)).await;
        })
        .await;
        log::trace!("Started first timer for {id:?}");
    }

    /// Starts the second timer for the given request. Does not keep track of any past timeouts.
    pub async fn start_second(&mut self, id: RequestId) {
        let tx = self.tx_self.clone();
        self.start(id, async move {
            let _ = tx.send(TimeoutProtocol::SecondTimeout(id)).await;
        })
        .await;
        log::trace!("Started second timer for {id:?}");
    }

    async fn start<F: Future + Send + 'static>(&mut self, id: RequestId, future: F) {
        if let Entry::Vacant(e) = self.timers.lock().await.entry(id) {
            e.insert(Timer::spawn(self.duration, future));
        } else {
            log::warn!("A timer for request {id:?} already exists");
        }
    }

    /// Cancels all currently-running timers for the given requests if they haven't already timed
    /// out.
    pub async fn cancel_all(&mut self, ids: Vec<&RequestId>) {
        let mut lock = self.timers.lock().await;
        for id in ids {
            if let Some(mut timer) = lock.remove(id) {
                timer.cancel();
            }
        }
    }
}

struct Timer(JoinHandle<()>);

impl Timer {
    pub fn spawn<F: Future + Send + 'static>(duration: Duration, future: F) -> Self {
        Timer(tokio::spawn(async move {
            tokio::time::sleep(duration).await;
            future.await;
        }))
    }

    pub fn cancel(&mut self) {
        self.0.abort();
    }
}
