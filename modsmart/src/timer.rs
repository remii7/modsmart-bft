use std::time::Duration;

use tokio::task::JoinHandle;

pub(crate) struct Timer(JoinHandle<()>);

impl Timer {
    pub fn start<F: Fn() + Send + 'static>(timeout: Duration, callback: F) -> Self {
        Timer(tokio::spawn(async move {
            tokio::time::sleep(timeout).await;
            callback();
        }))
    }

    pub fn cancel(&mut self) {
        self.0.abort();
    }
}
