use std::error::Error;

/// Shorthand for `Box<dyn Error + Send + Sync>`.
pub type DynError = Box<dyn Error + Send + Sync>;
