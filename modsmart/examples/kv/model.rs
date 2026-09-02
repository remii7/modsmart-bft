use std::collections::HashMap;

use modsmart::state::{Command, CommandResult, State};
use serde::{Deserialize, Serialize};

use serde_wrapper::{deserialize, deserialize_no_log, serialize};

#[derive(Serialize, Deserialize, Debug)]
pub enum KVCommand {
    Put { key: String, value: String },
    Get { key: String },
    Del { key: String },
}

#[derive(Serialize, Deserialize, Debug)]
pub enum KVResult {
    Ok,
    Value(String),
    Err(String),
}

pub struct StateWrapper {
    entries: HashMap<String, String>,
}

impl StateWrapper {
    pub fn new() -> Self {
        Self { entries: HashMap::new() }
    }
}

impl State for StateWrapper {
    fn execute(&mut self, command: &Command) -> CommandResult {
        let result = match deserialize::<KVCommand>(command) {
            Ok(KVCommand::Put { key, value }) => {
                self.entries.insert(key, value);
                KVResult::Ok
            }
            Ok(KVCommand::Get { key }) => match self.entries.get(&key) {
                Some(value) => KVResult::Value(value.clone()),
                None => KVResult::Err("Entry not found".into()),
            },
            Ok(KVCommand::Del { key }) => match self.entries.remove(&key) {
                Some(_) => KVResult::Ok,
                None => KVResult::Err("Entry not found".into()),
            },
            Err(e) => KVResult::Err(e.to_string()),
        };
        serialize(&result).expect("Failed to serialize result")
    }

    fn is_command_valid(&self, command: &Command) -> bool {
        deserialize_no_log::<KVCommand>(command).is_ok()
    }
}
