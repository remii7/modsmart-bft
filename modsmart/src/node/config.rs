use std::time::Duration;

use crate::types::FairnessPredicate;

pub struct Config {
    pub request_timeout: Duration,
    pub timeout_buffer_size: usize,
    pub fairness_predicate: Box<FairnessPredicate>,
    pub hostname: String,
}

#[derive(Default)]
pub struct ConfigBuilder {
    request_timeout: Duration,
    timeout_buffer_size: usize,
    fairness_predicate: Option<Box<FairnessPredicate>>,
    hostname: String,
}

#[derive(Debug)]
pub enum ConfigError {
    PredicateNotSet,
}

const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);
const TIMEOUT_BUFFER_SIZE: usize = 256;

impl ConfigBuilder {
    /// Creates a new [`ConfigBuilder`] for constructing [`Config`] objects.
    ///
    /// `fairness_predicate` must be provided manually via the
    /// [`ConfigBuilder::fairness_predicate()`] method.
    /// Default values:
    /// - `request_timeout` (500 ms)
    /// - `timeout_buffer_size` (256)
    #[must_use]
    pub fn new() -> ConfigBuilder {
        Self {
            request_timeout: REQUEST_TIMEOUT,
            timeout_buffer_size: TIMEOUT_BUFFER_SIZE,
            fairness_predicate: None,
            hostname: String::default(),
        }
    }

    #[must_use]
    pub fn request_timeout(mut self, duration: Duration) -> ConfigBuilder {
        self.request_timeout = duration;
        self
    }

    #[must_use]
    pub fn timeout_buffer_size(mut self, size: usize) -> ConfigBuilder {
        self.timeout_buffer_size = size;
        self
    }

    #[must_use]
    pub fn fairness_predicate(mut self, predicate: Box<FairnessPredicate>) -> ConfigBuilder {
        self.fairness_predicate = Some(predicate);
        self
    }

    #[must_use]
    pub fn hostname(mut self, hostname: &str) -> ConfigBuilder {
        self.hostname = hostname.to_string();
        self
    }

    /// .
    ///
    /// # Errors
    ///
    /// This function will return an error if .
    pub fn build(self) -> Result<Config, ConfigError> {
        match self.fairness_predicate {
            Some(pred) => Ok(Config {
                request_timeout: self.request_timeout,
                timeout_buffer_size: self.timeout_buffer_size,
                fairness_predicate: pred,
                hostname: self.hostname,
            }),
            None => Err(ConfigError::PredicateNotSet),
        }
    }
}
