use std::io;

use crate::client::KVClient;

pub async fn start_cli(mut client: KVClient) {
    const COMMANDS: &str = "Commands: put <key> <value> | get <key> | del <key>";
    let mut buffer = String::new();
    let stdin = io::stdin();

    println!("{COMMANDS}");
    while stdin.read_line(&mut buffer).is_ok() {
        let elems: Vec<_> = buffer.trim().splitn(3, ' ').collect();
        let result = match elems.as_slice() {
            ["put", key, value] => client.put(key, value).await.map(|()| "Done".to_string()),
            ["get", key] => client.get(key).await.map(|v| format!("{v:?}")),
            ["del", key] => client.del(key).await.map(|()| "Done".to_string()),
            _ => Ok(COMMANDS.to_string()),
        };
        match result {
            Ok(msg) => println!("{msg}"),
            Err(e) => println!("Error: {e}"),
        }
        buffer.clear();
    }
}
