use std::{collections::HashMap, error::Error, fs, path::Path};

use modsmart::{
    common::NodeAddr,
    signing::{CertificateDer, PrivateKey, PublicKey},
    trust::Trusted,
};
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const REPLICA_CONFIG_FILE: &str = "replicas.toml";
const CLIENT_CONFIG_FILE: &str = "clients.toml";
const REPLICA_PUBLIC_DIR: &str = "public/replica/";
const CLIENT_PUBLIC_DIR: &str = "public/client/";

#[derive(Serialize, Deserialize)]
#[serde(bound = "T: DeserializeOwned")]
struct ConfigVec<T: Serialize + DeserializeOwned> {
    list: Vec<T>,
}

#[derive(Serialize, Deserialize)]
struct ConfigFileUnit {
    address: String,
    port: usize,
    hostname: String,
}

pub(crate) struct SetupParams {
    pub private_key: PrivateKey,
    pub trusted_replicas: Trusted,
    pub trusted_clients: Trusted,
    pub hostname_map: HashMap<NodeAddr, String>,
}

struct IntermediateData {
    trusted: Trusted,
    units: ConfigVec<ConfigFileUnit>,
    addrs: Vec<NodeAddr>,
}

impl IntermediateData {
    fn get(
        config_path: &Path, public_dir: &str, config_file: &str,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let pubkeys = read_all(&config_path.join(public_dir), read_public_key)?;
        let certs = read_all(&config_path.join(public_dir), read_certificate)?;

        let units: ConfigVec<ConfigFileUnit> =
            toml::from_str(&fs::read_to_string(config_path.join(config_file))?)?;
        if units.list.len() != certs.len() || units.list.len() != pubkeys.len() {
            let e = format!(
                "# of nodes declared in config file {config_file} != # of available certs/keys"
            );
            return Err(e.into());
        }

        let addrs: Vec<NodeAddr> = units
            .list
            .iter()
            .map(|r| format!("{}:{}", r.address, r.port).parse().unwrap())
            .collect();

        let trusted = Trusted::from_split(addrs.clone(), pubkeys, certs);
        Ok(Self { trusted, units, addrs })
    }
}

impl SetupParams {
    pub fn read(config_path: &Path, privkey: &Path) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let private_key = read_private_key(privkey)?;

        let replicas = IntermediateData::get(config_path, REPLICA_PUBLIC_DIR, REPLICA_CONFIG_FILE)?;
        let clients = IntermediateData::get(config_path, CLIENT_PUBLIC_DIR, CLIENT_CONFIG_FILE)?;

        let hostname_map: HashMap<NodeAddr, String> = replicas
            .units
            .list
            .iter()
            .enumerate()
            .map(|(idx, r)| (replicas.addrs[idx], r.hostname.clone()))
            .chain(
                clients
                    .units
                    .list
                    .iter()
                    .enumerate()
                    .map(|(idx, c)| (clients.addrs[idx], c.hostname.clone())),
            )
            .collect();

        Ok(Self {
            private_key,
            trusted_replicas: replicas.trusted,
            trusted_clients: clients.trusted,
            hostname_map,
        })
    }
}

fn read_public_key(path: &Path) -> Result<PublicKey, Box<dyn Error + Send + Sync>> {
    match path.extension() {
        Some(extension) if extension == "pem" => Ok(PublicKey::from_pem(path)?),
        _ => Err("Incorrect extension".into()),
    }
}

fn read_private_key(path: &Path) -> Result<PrivateKey, Box<dyn Error + Send + Sync>> {
    match path.extension() {
        Some(extension) if extension == "key" => Ok(PrivateKey::from_pkcs8_pem(path)?),
        _ => Err("Incorrect extension".into()),
    }
}

fn read_certificate(path: &Path) -> Result<CertificateDer<'static>, Box<dyn Error + Send + Sync>> {
    match path.extension() {
        Some(extension) if extension == "crt" => Ok(CertificateDer::from_pem_file(path)?),
        _ => Err("Incorrect extension".into()),
    }
}

fn read_all<T, F>(path: &Path, read: F) -> Result<Vec<T>, Box<dyn Error + Send + Sync>>
where
    F: Fn(&Path) -> Result<T, Box<dyn Error + Send + Sync>>,
{
    let mut out = Vec::new();
    for entry in fs::read_dir(path)? {
        let file_path = entry?.path();
        if let Ok(res) = read(&file_path) {
            out.push(res);
        }
    }
    Ok(out)
}
