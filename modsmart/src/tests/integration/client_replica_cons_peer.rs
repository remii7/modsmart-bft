use serialization::serialize;
use std::time::Duration;
use tokio::{task::JoinSet, time::timeout};

use crate::{
    client::config::ClientConfig,
    consensus::ConsensusManager,
    tests::{common::assert_tasks_do_not_panic, integration::Fixture},
};

const DEFAULT_CLIENT_COUNT: usize = 1;
const DEFAULT_REPLICA_COUNT: usize = 4;
const DEFAULT_ASSERT_WAIT: Duration = Duration::from_millis(750);
const REQUEST_COUNT: usize = 100;

#[tokio::test(flavor = "multi_thread")]
async fn total_order_is_satisfied_across_all_replicas() {
    use fixture::{Op, OpTracker, ReplicaResult};

    let mut fixture = Fixture::new(DEFAULT_CLIENT_COUNT, DEFAULT_REPLICA_COUNT);
    let mut set = JoinSet::new();
    let mut results = Vec::new();

    for _ in 0..DEFAULT_REPLICA_COUNT {
        let result = ReplicaResult::default();
        results.push(result.clone());
        let mut replica = fixture.create_replica_with_config(
            OpTracker(result),
            ConsensusManager::new(),
            Fixture::base_replica_config().request_timeout(Duration::from_secs(5)),
        );
        set.spawn(async move {
            replica.listen().await;
        });
    }

    let mut client =
        fixture.create_client_with_config(ClientConfig::builder().timeout(Duration::MAX));

    let ops = (0..i64::try_from(REQUEST_COUNT).unwrap()).map(Op::Nop);
    for op in ops.clone() {
        let cmd = serialize(&op).unwrap();
        client.invoke(cmd).expect("Invoke failed");
    }

    // If this check succeeds even though logs show messages like "expected seq 79, got 65" where
    // the expected values are always higher than those of the received requests, it just means
    // replicas got those requests from the leader first and then from the client.
    timeout(Duration::from_secs(20), async {
        while !results.iter().all(|r| r.op_log.lock().unwrap().len() >= REQUEST_COUNT) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Not all replicas executed every request");

    let logs: Vec<Vec<Op>> = results.iter().map(|r| r.op_log.lock().unwrap().clone()).collect();
    let reference = &logs[0];
    for (i, log) in logs.iter().enumerate() {
        assert_eq!(log, reference, "Replica {i}'s log differs from the others");
    }
    assert_tasks_do_not_panic(set, DEFAULT_ASSERT_WAIT).await;
}

mod fixture {
    use std::sync::{Arc, Mutex};

    use crate::state::{Command, CommandResult, State};

    use serde::{Deserialize, Serialize};
    use serialization::deserialize;

    #[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
    pub(crate) enum Op {
        Nop(i64),
    }

    #[derive(Clone, Default)]
    pub(crate) struct ReplicaResult {
        pub op_log: Arc<Mutex<Vec<Op>>>,
    }

    pub(crate) struct OpTracker(pub ReplicaResult);

    impl State for OpTracker {
        fn execute(&mut self, cmd: &Command) -> CommandResult {
            let op = match deserialize::<Op>(cmd) {
                Ok(op) => op,
                Err(e) => panic!("Invalid operator: {e}"),
            };
            self.0.op_log.lock().unwrap().push(op);
            vec![]
        }

        fn is_command_valid(&self, cmd: &Command) -> bool {
            deserialize::<Op>(cmd).inspect_err(|e| log::error!("{e}")).is_ok()
        }
    }
}
