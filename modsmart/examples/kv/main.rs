mod app;
mod client;
mod config;
mod faulty;
mod model;
mod service;
mod terminal;

use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    app::run(std::env::args()).await
}
