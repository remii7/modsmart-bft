use std::{error::Error, fs, path::Path};

use modsmart::{
    signing::{PrivateKey, PublicKey},
    trust::Trusted,
};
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
    public_key: String,
}

pub(crate) struct SetupParams {
    pub private_key: PrivateKey,
    pub trusted_replicas: Trusted,
    pub trusted_clients: Trusted,
}

struct IntermediateData {
    trusted: Trusted,
}

impl IntermediateData {
    fn get(
        config_path: &Path, public_dir: &str, config_file: &str,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let units: ConfigVec<ConfigFileUnit> =
            toml::from_str(&fs::read_to_string(config_path.join(config_file))?)?;

        let nodes: Vec<_> = units
            .list
            .iter()
            .map(|u| {
                let addr = format!("{}:{}", u.address, u.port).parse().unwrap();
                let key_file = format!("{}.pem", u.public_key);
                let key = read_public_key(&config_path.join(public_dir).join(key_file.as_str()))
                    .expect(format!("Failed to read public key {key_file}").as_str());
                (addr, key)
            })
            .collect();

        Ok(Self { trusted: Trusted::new(nodes) })
    }
}

impl SetupParams {
    pub fn read(config_path: &Path, privkey: &Path) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let private_key = read_private_key(privkey)?;
        let replicas = IntermediateData::get(config_path, REPLICA_PUBLIC_DIR, REPLICA_CONFIG_FILE)?;
        let clients = IntermediateData::get(config_path, CLIENT_PUBLIC_DIR, CLIENT_CONFIG_FILE)?;
        Ok(Self {
            private_key,
            trusted_replicas: replicas.trusted,
            trusted_clients: clients.trusted,
        })
    }
}

fn read_public_key(path: &Path) -> Result<PublicKey, Box<dyn Error + Send + Sync>> {
    match path.extension() {
        Some(extension) if extension == "pem" => {
            let pem = std::fs::read_to_string(path)?;
            Ok(PublicKey::from_pem(&pem)?)
        }
        _ => Err("Incorrect extension".into()),
    }
}

fn read_private_key(path: &Path) -> Result<PrivateKey, Box<dyn Error + Send + Sync>> {
    match path.extension() {
        Some(extension) if extension == "key" => {
            let pem = std::fs::read_to_string(path)?;
            Ok(PrivateKey::from_pkcs8_pem(&pem)?)
        }
        _ => Err("Incorrect extension".into()),
    }
}
