use std::{env::Args, error::Error, path::Path};

use crate::{client::KVClient, config::SetupParams, service::KVBackend, terminal::start_cli};

const USAGE: &str = "Usage: {client | replica | faulty-replica} <id> <config-path> <privkey-path>";

pub async fn run(args: Args) -> Result<(), Box<dyn Error + Send + Sync>> {
    env_logger::builder().filter_level(log::LevelFilter::Info).init();

    let args = args.skip(1).collect::<Vec<_>>();
    let role = get_arg(&args, 0)?;
    let id = get_arg(&args, 1)?.parse().map_err(|_| "ID must be a number")?;
    let config_path = get_arg(&args, 2).map(Path::new)?;
    let privkey_path = get_arg(&args, 3).map(Path::new)?;

    let setup = SetupParams::read(config_path, privkey_path)?;

    match role.as_str() {
        "client" => start_cli(KVClient::new(setup, id)).await,
        r @ ("replica" | "faulty-replica") => KVBackend::new(setup, id, r).run().await,
        _ => return Err(USAGE.into()),
    }

    Ok(())
}

fn get_arg(args: &[String], idx: usize) -> Result<&String, Box<dyn Error + Send + Sync>> {
    Ok(args.get(idx).ok_or(USAGE)?)
}
