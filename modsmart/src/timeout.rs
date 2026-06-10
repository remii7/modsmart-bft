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

pub(crate) struct TimeoutTracker {
    pub rx_first_timeout: mpsc::Receiver<RequestId>,
    pub rx_second_timeout: mpsc::Receiver<RequestId>,
    timers: Arc<Mutex<HashMap<RequestId, Timer>>>,
    tx_self: mpsc::Sender<TimeoutProtocol>,
}

impl TimeoutTracker {
    pub fn new(buffer_size: usize) -> Self {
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
                        log::info!("Request {id}: first timeout");
                    }
                    TimeoutProtocol::SecondTimeout(id) => {
                        let _ = tx_second_timeout.send(id).await;
                        timers_.lock().await.remove(&id);
                        log::info!("Request {id}: second timeout");
                    }
                }
            }
        });

        TimeoutTracker { rx_first_timeout, rx_second_timeout, timers, tx_self }
    }

    pub async fn start_first(&mut self, id: RequestId, duration: Duration) {
        let tx = self.tx_self.clone();
        self.start(id, duration, async move {
            let _ = tx.send(TimeoutProtocol::FirstTimeout(id)).await;
        })
        .await;
        log::trace!("Request {id}: first timer started");
    }

    pub async fn start_second(&mut self, id: RequestId, duration: Duration) {
        let tx = self.tx_self.clone();
        self.start(id, duration, async move {
            let _ = tx.send(TimeoutProtocol::SecondTimeout(id)).await;
        })
        .await;
        log::trace!("Request {id}: second timer started");
    }

    async fn start<F: Future + Send + 'static>(
        &mut self, id: RequestId, duration: Duration, future: F,
    ) {
        if let Entry::Vacant(e) = self.timers.lock().await.entry(id) {
            e.insert(Timer::spawn(duration, future));
        } else {
            log::warn!("A timer for request {id} already exists");
        }
    }

    pub async fn cancel_all(&mut self, ids: Vec<&RequestId>) {
        let mut lock = self.timers.lock().await;
        for id in ids {
            let Some(mut timer) = lock.remove(id) else {
                log::warn!("No timer exists for request {id}");
                continue;
            };
            timer.cancel();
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
