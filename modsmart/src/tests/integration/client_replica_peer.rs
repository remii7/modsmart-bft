use std::time::Duration;

use tokio::task::JoinSet;

use crate::{
    client::config::ClientConfig,
    state::MockState,
    tests::{
        common::assert_tasks_do_not_panic,
        integration::{
            Fixture,
            client_replica_peer::fixture::{MockConsensus, RoleType},
        },
    },
};

const DEFAULT_CLIENT_COUNT: usize = 1;
const DEFAULT_REPLICA_COUNT: usize = 4;
const DEFAULT_ASSERT_WAIT: Duration = Duration::from_millis(750);

#[tokio::test(flavor = "multi_thread")]
async fn receive_expected_reply_using_only_correct_replicas() {
    const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
    let (mut fixture, tasks) = setup_correct_replicas_for_echo(DEFAULT_REPLICA_COUNT);
    let mut client =
        fixture.create_client_with_config(ClientConfig::builder().timeout(CLIENT_TIMEOUT));
    let echo_string = b"hi";

    let cmd_result = client
        .invoke(echo_string.to_vec())
        .expect("Invoke failed")
        .await
        .expect("Failed to receive reply");
    assert_eq!(&cmd_result, echo_string, "Wrong result");
    assert_tasks_do_not_panic(tasks, DEFAULT_ASSERT_WAIT).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cannot_reach_reply_quorum_with_1_correct_replica_and_3_unresponsive() {
    const CLIENT_TIMEOUT: Duration = Duration::from_millis(500);
    // Pretending the other 3 are dead
    let (mut fixture, tasks) = setup_correct_replicas_for_echo(1);
    let mut client =
        fixture.create_client_with_config(ClientConfig::builder().timeout(CLIENT_TIMEOUT));
    let echo_string = b"hi";

    let res = client.invoke(echo_string.to_vec()).expect("Invoke failed").await;
    assert!(res.is_err());
    assert_tasks_do_not_panic(tasks, DEFAULT_ASSERT_WAIT).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn faulty_leader_triggers_a_regency_change_with_3_correct_replicas() {
    const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
    let mut fixture = Fixture::new(DEFAULT_CLIENT_COUNT, DEFAULT_REPLICA_COUNT);
    let mut client =
        fixture.create_client_with_config(ClientConfig::builder().timeout(CLIENT_TIMEOUT));
    let mut set = JoinSet::new();

    // Spawning a faulty leader that prevents all replicas from reaching a consensus
    let mut state = MockState::new();
    state.expect_execute().return_once(Clone::clone);
    state.expect_is_command_valid().return_const(true);
    let mut replica =
        fixture.create_replica(state, MockConsensus::new(RoleType::RegencyChangeFaultyLeader));
    set.spawn(async move {
        replica.listen().await;
    });

    // To simulate a consensus not being reached right away, replicas will save the batch for when
    // the sync phase ends, at which point a Decision will be created with the new leader on
    // VP-Timeout (or at least this is what I expect will happen using a proper consensus protocol).
    for _ in 1..DEFAULT_REPLICA_COUNT {
        let mut state = MockState::new();
        state.expect_execute().return_once(Clone::clone);
        state.expect_is_command_valid().return_const(true);
        let mut replica = fixture
            .create_replica(state, MockConsensus::new(RoleType::RegencyChangeCorrectReplica));
        set.spawn(async move {
            replica.listen().await;
        });
    }

    let echo_string = b"hi";
    let cmd_result = client
        .invoke(echo_string.to_vec())
        .expect("Invoke failed")
        .await
        .expect("Failed to receive reply");
    assert_eq!(&cmd_result, echo_string, "Wrong result");
    assert_tasks_do_not_panic(set, DEFAULT_ASSERT_WAIT).await;
}

fn setup_correct_replicas_for_echo(correct: usize) -> (Fixture, JoinSet<()>) {
    let mut fixture = Fixture::new(DEFAULT_CLIENT_COUNT, DEFAULT_REPLICA_COUNT);
    let mut set = JoinSet::new();

    for _ in 0..correct {
        let mut state = MockState::new();
        state.expect_execute().return_once(Clone::clone);
        state.expect_is_command_valid().return_const(true);
        let mut replica = fixture.create_replica(state, MockConsensus::new(RoleType::Echo));
        set.spawn(async move {
            replica.listen().await;
        });
    }
    (fixture, set)
}

mod fixture {
    use crate::{
        common::ConsensusInstance,
        replica::{
            context::ReplicaContext,
            vpconsensus::{Decision, ProtocolMessage, VPConsensus, test::MockProof},
        },
        request::RequestId,
    };

    use std::{error::Error, mem};

    use bytes::Bytes;
    use network::{
        crypto::{digest::Digest, signing::Signable},
        trust::{NodeId, Trusted},
    };
    use serde::{Deserialize, Serialize};
    use serialization::serialize;

    pub(crate) enum RoleType {
        // Used in the echo tests
        Echo,
        // Both used in the regency change test
        RegencyChangeFaultyLeader,
        RegencyChangeCorrectReplica,
    }

    pub(crate) struct MockConsensus {
        role: RoleType,
        // Used in the regency change test by RegencyChangeCorrectReplica
        pending: Vec<RequestId>,
        deciding: bool,
        instance: ConsensusInstance,
    }

    impl MockConsensus {
        pub(crate) fn new(role: RoleType) -> Self {
            Self { role, pending: Vec::new(), deciding: false, instance: 1 }
        }
    }

    impl VPConsensus for MockConsensus {
        // Dirty shortcut so that decisions can be created in propose() and timeout()
        type Protocol = FakeProtocol;
        type Proof = MockProof;

        fn verify_proof(
            &self, _: &Decision, proof: &Self::Proof, _: &Trusted,
        ) -> Result<(), Box<dyn Error + Send + Sync>> {
            match proof {
                MockProof::Valid => Ok(()),
                MockProof::Invalid => Err("Invalid".into()),
            }
        }

        fn handle_message(
            &mut self, _: NodeId, proto: Self::Protocol, _: ReplicaContext<'_, Self::Proof>,
        ) -> Option<(Decision, Self::Proof)> {
            self.deciding = false;
            self.instance += 1;
            Some(proto.0)
        }

        fn propose(
            &mut self, _: ConsensusInstance, mut batch: Vec<RequestId>,
            ctx: ReplicaContext<'_, Self::Proof>,
        ) {
            self.deciding = true;
            match self.role {
                RoleType::Echo => {
                    let decision =
                        Decision::new(ctx.requests.clone_by_id(batch.iter()), self.instance);
                    let proto = FakeProtocol((decision, MockProof::Valid));
                    let pub_key = ctx.auth.private_key().public_key();
                    let own_address = ctx.auth.replicas().addr_by_public_key(&pub_key).unwrap();
                    ctx.sender.send(own_address, Bytes::from(serialize(&proto).unwrap()));
                }
                RoleType::RegencyChangeFaultyLeader => {
                    log::error!("Faulty leader: ignoring propose");
                }
                RoleType::RegencyChangeCorrectReplica => {
                    mem::swap(&mut self.pending, &mut batch);
                }
            }
        }

        fn timeout(&mut self, instance: ConsensusInstance, ctx: ReplicaContext<'_, Self::Proof>) {
            match self.role {
                RoleType::Echo => {}
                RoleType::RegencyChangeFaultyLeader => {
                    log::error!("Faulty leader: ignoring timeout");
                }
                RoleType::RegencyChangeCorrectReplica => {
                    let ids = mem::take(&mut self.pending);
                    let decision = Decision::new(ctx.requests.clone_by_id(ids.iter()), instance);
                    let proto = FakeProtocol((decision, MockProof::Valid));
                    let pub_key = ctx.auth.private_key().public_key();
                    let own_address = ctx.auth.replicas().addr_by_public_key(&pub_key).unwrap();
                    ctx.sender.send(own_address, Bytes::from(serialize(&proto).unwrap()));
                }
            }
        }

        fn finalize_instance_of(&mut self, _: &Decision) {}

        fn is_deciding(&self) -> bool {
            self.deciding
        }
    }

    #[derive(Serialize, Deserialize)]
    pub(crate) struct FakeProtocol((Decision, MockProof));
    impl ProtocolMessage for FakeProtocol {}
    impl Signable for FakeProtocol {
        fn digest(&self) -> Digest {
            Digest::maker()
                .chain_update(self.0.0.digest().as_bytes())
                .chain_update(self.0.1.digest().as_bytes())
                .finalize()
        }
    }
}
