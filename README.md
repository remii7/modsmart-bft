# modsmart-bft

Implementation of the Mod-SMaRt BFT SMR algorithm, introduced by João Sousa and Alysson Bessani
in their paper titled ["From Byzantine Consensus to BFT State Machine Replication: A Latency-Optimal
Transformation"](https://www.di.fc.ul.pt/~bessani/publications/edcc12-modsmart.pdf).

The library is **not meant for production use**. It lacks state transfer, checkpoints,
reconfiguration, and a proper mechanism for resuming consensus instances after view changes
(currently, the new leader will always restart the interrupted instance and discard any prior
progress).

The VP-Consensus implementation used here is a heavily-modified port of the consensus module
from the [`bafomet`](https://github.com/sug0/bafomet/) library by Tiago Carvalho (sug0).

## Usage

To use `modsmart-bft`, you should first implement the [`State`](modsmart/src/state.rs) trait, which
replicas depend on to validate commands and forward them to the replicated state.

Client and replica nodes will sign and verify messages via the
[`Keyring`](network/src/keyring.rs) trait. Instances of the provided implementation
([`SimpleKeyring`](network/src/keyring.rs)) expect a list of trusted
address-public key pairs (one for each client and replica in the system), plus the private key of
the node that will use the specific keyring.

Fully-working code that shows how to configure `modsmart-bft` can be found in the
[`kv`](modsmart/examples/kv) example directory; specifically, see
[`client.rs`](modsmart/examples/kv/client.rs) and
[`service.rs`](modsmart/examples/service.rs) for client and replica configuration respectively.

### Required Dependencies

- `tokio`

## Cargo features

- `keygen`: exposes utility functions for generating ed25519 key pairs
- `internals`: exposes some internal data structures for testing purposes, used in the `kv`
example

## Running the `kv` example

It's a simple key-value store system where 1 client and up to 4 replicas (either correct or faulty) 
can be spawned as Docker containers.  
Make sure all replicas are running before issuing commands through the client.  

> `buildx` is required to build the image.

---

From the directory you've cloned this repo into:
```
$ modsmart-bft/modsmart/examples/kv/containers/setup.sh
$ cd modsmart-bft/modsmart/examples/kv/containers
```

Spawning the client:
```
$ ./spawn.sh client 0
```

Spawning a correct replica (\<id\> between 0 and 3)
```
$ ./spawn.sh replica <id>
```

Spawning a faulty replica (see [`faulty.rs`](modsmart/examples/kv/faulty.rs))
```
$ ./spawn.sh faulty-replica <id>
```

(Optional) Delete the Docker network created for the example when you're done
```
$ docker network rm kvnet
```

## Running tests

```
$ cargo test --release -- --test-threads 1
```

Append `--no-capture` to the above to show logs. Using more than one thread will cause various
tests to fail due to port conflicts.

## AI disclosure

I used Claude Sonnet 5.5 to review my own code and to assist with writing some of the tests in this
codebase.

## Future Steps

- Reuse parts of this library to fully implement a more state-of-the-art BFT algo (Narwhal, Prosecutor?)
- Decide if I want to develop this further
