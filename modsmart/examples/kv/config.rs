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
struct ReplicaConfigFileUnit {
    address: String,
    port: usize,
    hostname: String,
}

#[derive(Serialize, Deserialize)]
struct ClientConfigFileUnit {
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

impl SetupParams {
    pub fn read(config_path: &Path, privkey: &Path) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let private_key = read_private_key(privkey)?;
        let replica_pubkeys = read_all(&config_path.join(REPLICA_PUBLIC_DIR), read_public_key)?;
        let replica_certs = read_all(&config_path.join(REPLICA_PUBLIC_DIR), read_certificate)?;
        let client_pubkeys = read_all(&config_path.join(CLIENT_PUBLIC_DIR), read_public_key)?;
        let client_certs = read_all(&config_path.join(CLIENT_PUBLIC_DIR), read_certificate)?;

        let replicas: ConfigVec<ReplicaConfigFileUnit> =
            toml::from_str(&fs::read_to_string(config_path.join(REPLICA_CONFIG_FILE))?)?;
        let clients: ConfigVec<ClientConfigFileUnit> =
            toml::from_str(&fs::read_to_string(config_path.join(CLIENT_CONFIG_FILE))?)?;
        if clients.list.len() != client_certs.len() || clients.list.len() != client_pubkeys.len() {
            return Err("# of clients declared in config file != # of available certs/keys".into());
        }
        if replicas.list.len() != replica_certs.len()
            || replicas.list.len() != replica_pubkeys.len()
        {
            return Err("# of replicas declared in config file != # of available certs/keys".into());
        }

        let replica_addrs: Vec<NodeAddr> = replicas
            .list
            .iter()
            .map(|r| format!("{}:{}", r.address, r.port).parse().unwrap())
            .collect();
        let client_addrs: Vec<NodeAddr> = clients
            .list
            .iter()
            .map(|c| format!("{}:{}", c.address, c.port).parse().unwrap())
            .collect();
        let trusted_replicas =
            Trusted::from_split(replica_addrs.clone(), replica_pubkeys, replica_certs);
        let trusted_clients =
            Trusted::from_split(client_addrs.clone(), client_pubkeys, client_certs);

        let hostname_map: HashMap<NodeAddr, String> = replicas
            .list
            .iter()
            .enumerate()
            .map(|(idx, r)| (replica_addrs[idx], r.hostname.clone()))
            .chain(
                clients
                    .list
                    .iter()
                    .enumerate()
                    .map(|(idx, c)| (client_addrs[idx], c.hostname.clone())),
            )
            .collect();

        Ok(Self { private_key, trusted_replicas, trusted_clients, hostname_map })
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
