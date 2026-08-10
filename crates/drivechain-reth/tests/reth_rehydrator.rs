use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    marker::PhantomData,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
};

#[cfg(unix)]
use std::{
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[cfg(all(unix, feature = "process-harness"))]
use std::{process::Stdio, thread, time::Instant};

use alloy_consensus::{TxLegacy, TxReceipt as _};
use alloy_eips::eip2718::Encodable2718;
use alloy_genesis::{ChainConfig, Genesis, GenesisAccount};
use alloy_primitives::{
    Address, B256, Bytes, TxKind, U256, keccak256,
    map::{AddressMap, B256Map},
};
use alloy_rlp::Decodable;
use drivechain_adapter::{
    AdapterError, ExpectedIdentity, ParentAnchor, ParentChainView,
    grpc::{
        GrpcEnforcerAdapter,
        proto::cusf::{common::v1 as common, mainchain::v1 as main},
    },
    parent_rpc::{BitcoinParentRpc, HttpJsonRpc},
};
use drivechain_controller::{
    journal::{CtipRecord, JournalStore, ParentRecord, Transition},
    m6::{authenticate_successful_m6, transaction_id},
    portal::{AuthenticatedPortalLog, WITHDRAWAL_PORTAL_ADDRESS},
    withdrawal_network_policy::construct_network_bundle,
};
use drivechain_engine::{
    ExecutionPlan, SettlementMember, SettlementResolution, WEI_PER_PARENT_ATOMIC_UNIT,
    block_environment::{
        BLOCK_ENVIRONMENT_VERSION, BlockEnvironmentConfigV1, BlockEnvironmentProductionGatesV1,
        ForkIdentifierV1, parent_prev_randao,
    },
};
use drivechain_reth::{
    EVM_CHAIN_ID, apply_authenticated_deposits, apply_authenticated_settlements,
    apply_portal_requests,
    bmm::{
        BMM_METADATA_VERSION, BMM_PROTOCOL_VERSION, BMM_SIDECAR_VERSION, BMM_SIDECHAIN_SLOT,
        BidRequest, BidState, BmmStore, ParentAcceptance, ParentTreePlanV1, PersistedCandidate,
        PrepareOutcome, capture_candidate_execution_witness,
    },
    candidate_builder::{
        build_candidate as build_production_candidate, execution_plan_for_tip, execution_plan_since,
    },
    canonical_persistence::{
        CanonicalBlockRecord, CanonicalCoordinator, CanonicalDatabase, CanonicalHead,
        CanonicalMutation, CommitOutcome, ControllerBinding, MetadataCompatibility,
        MetadataCompatibilityInput, metadata_compatibility,
    },
    daemon::{
        ASSEMBLED_NODE_CONFIG_VERSION, AssembledNodeConfigV1, DaemonModeV1, DaemonRpcV1,
        DaemonVolumesV1, DrivechainNodeV1, LOCAL_DEV_PARENT_GENESIS, LOCAL_DEV_PROPOSAL,
        ParentRpcCredentialsV1, PrivateProducerConfigV1, RequiredParentCapabilitiesV1,
        fetch_candidate_package_from_rpc, run_private_verifying_daemon_v1,
        validate_candidate_package_response,
    },
    live_node::{
        BidFuture, CandidateImportStager, LiveNodeDriver, PersistentLiveNode,
        PersistentLiveNodeError, PersistentLiveNodePaths, PersistentNodeCapabilities,
        RethCandidateStager, StockEnforcerBmm, TreeLiveNodeCore,
    },
    parent_transport::{
        AssembledTreePlanExecutorV1, AuthenticatedParentEvidenceV1, AuthenticatedParentPlanV1,
        AuthenticatedTreePlanExecutorV1, PARENT_ENFORCER_INTERFACE_VERSION, ParentEnforcerConfigV1,
        ParentReconcileOutcome, ParentTransportError, RethCanonicalTreeBackendConfigV1,
        RethCanonicalTreeBackendV1, StockEnforcerTransportV1,
    },
    payload_service::{
        PrevalidatedForkchoiceV1, RethCanonicalTreePortV1, RethForkchoiceStepV1,
        RethTreeTransitionRequestV1, drive_reth_tree_transition_v1, drivechain_payload_service,
    },
    pending_storage_key,
    reth_canonical_database::{RethCanonicalDatabase, RethDurableCanonicalView},
    reth_rehydrator::{EthereumExecutedBlockRehydrator, RethRehydrationError},
    tree_coordinator::{
        PreparedTreeTransitionV1, TreeCrashMarkerStoreV1, TreeCrashPhaseV1, TreeTransitionHeadsV1,
        TreeTransitionKindV1,
    },
};
use drivechain_types::{
    BundleOutcome, Cursor, Deposit, DrivechainBlockSidecar, DrivechainMetadataV3, Hash32, OutPoint,
    ParentEvent, ParentEventTag, PendingWithdrawalEntry, SupplySnapshot, SystemOperation,
    SystemOperationBatch, WithdrawalRequest, pending_withdrawals_root,
};
use jsonrpsee::{
    core::client::{ClientT, SubscriptionClientT},
    http_client::HttpClientBuilder,
    rpc_params,
    ws_client::WsClientBuilder,
};
use reth_chain_state::{
    ComputedTrieData, ExecutedBlock, NewCanonicalChain, PersistedBlockSubscriptions,
};
use reth_ethereum::{
    Block, Transaction,
    chainspec::{Chain, ChainSpec},
    evm::{
        EthEvmConfig,
        primitives::{
            ConfigureEvm, Evm, NextBlockEnvAttributes,
            execute::{BlockBuilder, BlockExecutor},
        },
        revm::{Database, database::StateProviderDatabase, db::State},
    },
    primitives::{
        Account, Bytecode, SealedBlock, SignedTransaction, StorageEntry,
        crypto::secp256k1::public_key_to_address,
    },
    provider::{
        BlockHashReader, BlockNumReader, BlockReader, CanonStateSubscriptions,
        DatabaseProviderFactory, HeaderProvider, OriginalValuesKnown, ProviderFactory,
        SaveBlocksMode, StateWriteConfig, StateWriter,
        db::{DatabaseEnv, init_db, mdbx::DatabaseArguments},
        providers::{RocksDBBuilder, StaticFileProvider},
        test_utils::{
            MockNodeTypesWithDB, create_test_provider_factory_with_chain_spec, insert_genesis,
        },
    },
};
use reth_execution_types::{
    BlockExecutionOutput, BlockExecutionResult, BundleStateInit, ExecutionOutcome, RevertsInit,
};
use reth_node_builder::{NodeBuilder, NodeConfig};
use reth_node_core::{
    args::DatadirArgs,
    dirs::{DataDirPath, MaybePlatformPath},
};
use reth_testing_utils::generators::{self, sign_tx_with_key_pair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_stream::StreamExt as _;

const PARENT_ANCHOR: [u8; 32] = [0xa1; 32];
const FUNDING_PARENT: [u8; 32] = [0xa0; 32];
const SUCCESS_PARENT: [u8; 32] = [0xaf; 32];
const COMMITTING_PARENT_A: [u8; 32] = [0xa2; 32];
const COMMITTING_PARENT_B: [u8; 32] = [0xa3; 32];
const SETTLED_PARENT_ATOMIC: u64 = 100_000;
const FAILED_PARENT_ATOMIC: u64 = 75_000;
const DEPOSIT_PARENT_ATOMIC: u64 = 50_000;
const PORTAL_REQUEST_WEI: u128 = 1_000_000_000_000_000;
const FAILED_REQUEST_WEI: u128 = FAILED_PARENT_ATOMIC as u128 * WEI_PER_PARENT_ATOMIC_UNIT as u128;

fn environment_config() -> BlockEnvironmentConfigV1 {
    BlockEnvironmentConfigV1 {
        version: BLOCK_ENVIRONMENT_VERSION,
        chain_id: EVM_CHAIN_ID,
        fork_identifier: ForkIdentifierV1::Prague,
        gas_limit: 30_000_000,
        production_gates: BlockEnvironmentProductionGatesV1::default(),
        production_authorized: false,
    }
}

fn portal_runtime() -> Bytes {
    let artifact: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../e2e/out/WithdrawalPortal.sol/WithdrawalPortal.json"
    ))
    .unwrap();
    let object = artifact["deployedBytecode"]["object"].as_str().unwrap();
    Bytes::from(alloy_primitives::hex::decode(object.strip_prefix("0x").unwrap_or(object)).unwrap())
}

fn p2wpkh(byte: u8) -> Vec<u8> {
    let mut script = vec![0x00, 0x14];
    script.extend([byte; 20]);
    script
}

fn request_calldata(destination: &[u8]) -> Bytes {
    let padded = (destination.len() + 31) & !31;
    let mut calldata = vec![0_u8; 4 + 96 + padded];
    calldata[..4].copy_from_slice(&keccak256("request(bytes,uint256)").0[..4]);
    calldata[28..36].copy_from_slice(&64_u64.to_be_bytes());
    calldata[60..68].copy_from_slice(&285_u64.to_be_bytes());
    calldata[92..100].copy_from_slice(&(destination.len() as u64).to_be_bytes());
    calldata[100..100 + destination.len()].copy_from_slice(destination);
    Bytes::from(calldata)
}

fn settled_request() -> WithdrawalRequest {
    WithdrawalRequest {
        evm_block_number: 0,
        transaction_index: 0,
        evm_tx_hash: [0x71; 32],
        evm_log_index: 0,
        requester: [0x72; 20],
        parent_destination: p2wpkh(0x73),
        parent_atomic_amount: SETTLED_PARENT_ATOMIC,
        max_parent_fee: 285,
    }
}

fn failed_request() -> WithdrawalRequest {
    WithdrawalRequest {
        evm_block_number: 0,
        transaction_index: 1,
        evm_tx_hash: [0x81; 32],
        evm_log_index: 0,
        requester: [0x82; 20],
        parent_destination: p2wpkh(0x83),
        parent_atomic_amount: FAILED_PARENT_ATOMIC,
        max_parent_fee: 285,
    }
}

fn chain_spec(sender: Address) -> Arc<ChainSpec> {
    let mut alloc = BTreeMap::new();
    let settled_id = settled_request().id().unwrap();
    let failed_id = failed_request().id().unwrap();
    alloc.insert(
        Address::from(WITHDRAWAL_PORTAL_ADDRESS),
        GenesisAccount {
            nonce: Some(1),
            balance: U256::from(PORTAL_REQUEST_WEI + FAILED_REQUEST_WEI),
            code: Some(portal_runtime()),
            storage: Some(BTreeMap::from([
                (
                    B256::from(pending_storage_key(settled_id).to_be_bytes::<32>()),
                    B256::from(U256::from(PORTAL_REQUEST_WEI).to_be_bytes::<32>()),
                ),
                (
                    B256::from(pending_storage_key(failed_id).to_be_bytes::<32>()),
                    B256::from(U256::from(FAILED_REQUEST_WEI).to_be_bytes::<32>()),
                ),
            ])),
            ..Default::default()
        },
    );
    alloc.insert(
        sender,
        GenesisAccount {
            balance: U256::from(100_000_000_000_000_000_u128),
            ..Default::default()
        },
    );
    Arc::new(
        ChainSpec::builder()
            .chain(Chain::from_id(EVM_CHAIN_ID))
            .genesis(Genesis {
                config: ChainConfig {
                    chain_id: EVM_CHAIN_ID,
                    ..Default::default()
                },
                timestamp: 1_750_000_000,
                gas_limit: 30_000_000,
                base_fee_per_gas: Some(1_000_000_000),
                alloc,
                ..Default::default()
            })
            .prague_activated()
            .build(),
    )
}

fn parent() -> ParentRecord {
    ParentRecord {
        hash: PARENT_ANCHOR,
        previous_hash: [0; 32],
        height: 1,
        timestamp: 1_750_000_001,
        cumulative_work: [1; 32],
        bmm_commitment: None,
        events: Vec::new(),
        ctip_after: None,
        raw_enforcer_response: vec![1],
    }
}

fn save_genesis<N>(factory: &reth_ethereum::provider::ProviderFactory<N>, spec: Arc<ChainSpec>)
where
    N: reth_ethereum::provider::providers::ProviderNodeTypes<
            Primitives = reth_ethereum::EthPrimitives,
            ChainSpec = ChainSpec,
        > + 'static,
{
    let root = insert_genesis(factory, spec.clone()).unwrap();
    assert_eq!(root, spec.genesis_header().state_root);
    let provider = factory.provider_rw().unwrap();
    let mut state_init = BundleStateInit::default();
    let mut revert_accounts = AddressMap::default();
    let mut contracts = B256Map::default();
    for (address, account) in &spec.genesis().alloc {
        let bytecode_hash = account.code.as_ref().map(|code| {
            let bytecode = Bytecode::new_raw(code.clone());
            let hash = keccak256(code);
            contracts.insert(hash, bytecode);
            hash
        });
        let storage = account
            .storage
            .as_ref()
            .map(|entries| {
                entries
                    .iter()
                    .map(|(key, value)| (*key, (U256::ZERO, U256::from_be_bytes(value.0))))
                    .collect::<B256Map<_>>()
            })
            .unwrap_or_default();
        revert_accounts.insert(
            *address,
            (
                Some(None),
                storage
                    .keys()
                    .map(|key| StorageEntry::new(*key, U256::ZERO))
                    .collect(),
            ),
        );
        state_init.insert(
            *address,
            (
                None,
                Some(Account {
                    nonce: account.nonce.unwrap_or_default(),
                    balance: account.balance,
                    bytecode_hash,
                }),
                storage,
            ),
        );
    }
    let reverts = RevertsInit::from_iter([(0, revert_accounts)]);
    let outcome = ExecutionOutcome::<reth_ethereum::Receipt>::new_init(
        state_init,
        reverts,
        contracts,
        Vec::new(),
        0,
        Vec::new(),
    );
    provider
        .write_state(
            &outcome,
            OriginalValuesKnown::Yes,
            StateWriteConfig::default(),
        )
        .unwrap();
    provider.commit().unwrap();
    save_genesis_block(factory, spec);
}

fn save_genesis_block<N>(
    factory: &reth_ethereum::provider::ProviderFactory<N>,
    spec: Arc<ChainSpec>,
) where
    N: reth_ethereum::provider::providers::ProviderNodeTypes<
            Primitives = reth_ethereum::EthPrimitives,
            ChainSpec = ChainSpec,
        > + 'static,
{
    let block =
        SealedBlock::<Block>::from_sealed_parts(spec.sealed_genesis_header(), Default::default())
            .try_recover()
            .unwrap();
    let executed = ExecutedBlock::new(
        Arc::new(block),
        Arc::new(BlockExecutionOutput {
            result: BlockExecutionResult {
                receipts: Vec::new(),
                requests: Default::default(),
                gas_used: 0,
                blob_gas_used: 0,
            },
            state: Default::default(),
        }),
        ComputedTrieData::default(),
    );
    let writer = factory.provider_rw().unwrap();
    writer
        .save_blocks(vec![executed], SaveBlocksMode::Full)
        .unwrap();
    writer.commit().unwrap();
}

fn build_candidate<N>(
    factory: &reth_ethereum::provider::ProviderFactory<N>,
    spec: Arc<ChainSpec>,
    controller: &JournalStore,
    key_pair: &secp256k1::Keypair,
) -> PersistedCandidate
where
    N: reth_ethereum::provider::providers::ProviderNodeTypes<
            Primitives = reth_ethereum::EthPrimitives,
            ChainSpec = ChainSpec,
        > + 'static,
{
    build_candidate_with_target(
        factory,
        spec,
        controller,
        key_pair,
        Address::repeat_byte(0x55),
    )
}

fn build_candidate_with_target<N>(
    factory: &reth_ethereum::provider::ProviderFactory<N>,
    spec: Arc<ChainSpec>,
    controller: &JournalStore,
    key_pair: &secp256k1::Keypair,
    target: Address,
) -> PersistedCandidate
where
    N: reth_ethereum::provider::providers::ProviderNodeTypes<
            Primitives = reth_ethereum::EthPrimitives,
            ChainSpec = ChainSpec,
        > + 'static,
{
    let witness = capture_candidate_execution_witness(controller, PARENT_ANCHOR).unwrap();
    let withdrawal_root = witness.pending_withdrawals_root().unwrap();
    let drivechain_root = DrivechainMetadataV3 {
        slot: BMM_SIDECHAIN_SLOT,
        previous_parent_height: witness.parent_anchor_height,
        previous_parent_hash: witness.parent_anchor_hash,
        current_cursor: witness.current_cursor,
        parent_events_root: witness.parent_events_root,
        pending_withdrawals_root: withdrawal_root,
        candidate_execution_witness_root: witness.root().unwrap(),
        active_m6id: None,
    }
    .drivechain_root();
    let batch = SystemOperationBatch {
        parent_hash: PARENT_ANCHOR,
        operations: Vec::new(),
    };
    let sidecar = DrivechainBlockSidecar {
        protocol_version: BMM_SIDECAR_VERSION,
        parent_anchor: PARENT_ANCHOR,
        drivechain_root,
        system_operations_root: batch.root().unwrap(),
        withdrawal_root,
        active_m6id: None,
    };

    let provider = factory.latest().unwrap();
    let mut state = State::builder()
        .with_database(StateProviderDatabase::new(provider.as_ref()))
        .with_bundle_update()
        .build();
    let sender = public_key_to_address(key_pair.public_key());
    let signed = sign_tx_with_key_pair(
        *key_pair,
        Transaction::Legacy(TxLegacy {
            chain_id: Some(EVM_CHAIN_ID),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 50_000,
            to: TxKind::Call(target),
            value: U256::from(1),
            input: Bytes::new(),
        }),
    )
    .try_into_recovered()
    .unwrap();
    assert_eq!(signed.signer(), sender);
    let parent = spec.sealed_genesis_header();
    let evm = EthEvmConfig::new(spec);
    let mut builder = evm
        .builder_for_next_block(
            &mut state,
            &parent,
            NextBlockEnvAttributes {
                timestamp: 1_750_000_001,
                suggested_fee_recipient: Address::repeat_byte(0x44),
                prev_randao: B256::from(parent_prev_randao(PARENT_ANCHOR, 1)),
                gas_limit: 30_000_000,
                parent_beacon_block_root: Some(B256::ZERO),
                withdrawals: Some(Default::default()),
                extra_data: Bytes::copy_from_slice(&drivechain_root),
                slot_number: None,
            },
        )
        .unwrap();
    builder.apply_pre_execution_changes().unwrap();
    builder.execute_transaction(signed).unwrap();
    let outcome = builder.finish(provider.as_ref(), None).unwrap();
    assert_eq!(outcome.execution_result.receipts.len(), 1);
    assert!(outcome.execution_result.receipts[0].status());
    let bytes = alloy_rlp::encode(outcome.block.sealed_block());
    let hash = outcome.block.hash().0;
    let record = CanonicalBlockRecord {
        metadata_version: Some(BMM_METADATA_VERSION),
        head: CanonicalHead {
            hash,
            number: 1,
            state_root: outcome.block.state_root.0,
            receipts_root: outcome.block.receipts_root.0,
        },
        parent_hash: parent.hash().0,
        sidecar: Some(sidecar.clone()),
    };
    PersistedCandidate {
        metadata_version: BMM_METADATA_VERSION,
        candidate: drivechain_controller::journal::CandidateRecord {
            hash,
            parent_evm_hash: [0; 32],
            number: 1,
            parent_anchor: PARENT_ANCHOR,
            sidecar,
        },
        block: record,
        execution_plan: ExecutionPlan {
            batch,
            settlements: Vec::new(),
        },
        execution_witness: witness,
        canonical_block_bytes_sha256: Sha256::digest(&bytes).into(),
        canonical_block_bytes: bytes,
    }
}

fn amount_wei(parent_atomic: u64) -> [u8; 32] {
    let mut amount = [0_u8; 32];
    amount[16..].copy_from_slice(
        &u128::from(parent_atomic)
            .checked_mul(u128::from(WEI_PER_PARENT_ATOMIC_UNIT))
            .unwrap()
            .to_be_bytes(),
    );
    amount
}

fn parent_record(
    hash: [u8; 32],
    previous_hash: [u8; 32],
    height: u32,
    work: u8,
    commitment: Option<[u8; 32]>,
    events: Vec<ParentEvent>,
    ctip_after: Option<CtipRecord>,
) -> ParentRecord {
    ParentRecord {
        hash,
        previous_hash,
        height,
        timestamp: 1_750_000_000 + u64::from(height),
        cumulative_work: [work; 32],
        bmm_commitment: commitment,
        events,
        ctip_after,
        raw_enforcer_response: vec![height as u8, work],
    }
}

fn lifecycle_plan(sender: Address) -> (ExecutionPlan, [u8; 32], [u8; 32], Deposit) {
    let settled = settled_request();
    let failed = failed_request();
    let settled_id = settled.id().unwrap();
    let failed_id = failed.id().unwrap();
    let succeeded_bundle = construct_network_bundle(0, vec![settled]).unwrap().bundle;
    let failed_bundle = construct_network_bundle(1, vec![failed]).unwrap().bundle;
    let deposit = Deposit {
        slot: BMM_SIDECHAIN_SLOT,
        sequence: 2,
        outpoint: OutPoint {
            txid: [0x62; 32],
            vout: 1,
        },
        recipient: *sender.0,
        parent_atomic_amount: DEPOSIT_PARENT_ATOMIC,
    };
    (
        ExecutionPlan {
            batch: SystemOperationBatch {
                parent_hash: PARENT_ANCHOR,
                operations: vec![
                    SystemOperation::SettleBundle {
                        bundle_id: succeeded_bundle.id().unwrap(),
                        outcome: BundleOutcome::Succeeded,
                    },
                    SystemOperation::SettleBundle {
                        bundle_id: failed_bundle.id().unwrap(),
                        outcome: BundleOutcome::Failed,
                    },
                    SystemOperation::CreditDeposit {
                        deposit_id: deposit.id(),
                        recipient: deposit.recipient,
                        amount_wei: amount_wei(deposit.parent_atomic_amount),
                    },
                ],
            },
            settlements: vec![
                SettlementResolution {
                    bundle_id: succeeded_bundle.id().unwrap(),
                    outcome: BundleOutcome::Succeeded,
                    members: vec![SettlementMember {
                        request_id: settled_id,
                        amount_wei: amount_wei(SETTLED_PARENT_ATOMIC),
                    }],
                },
                SettlementResolution {
                    bundle_id: failed_bundle.id().unwrap(),
                    outcome: BundleOutcome::Failed,
                    members: vec![SettlementMember {
                        request_id: failed_id,
                        amount_wei: amount_wei(FAILED_PARENT_ATOMIC),
                    }],
                },
            ],
        },
        settled_id,
        failed_id,
        deposit,
    )
}

fn initialize_lifecycle_controller(
    controller: &mut JournalStore,
    sender: Address,
) -> (ExecutionPlan, [u8; 32], [u8; 32], Deposit) {
    let funding = Deposit {
        slot: BMM_SIDECHAIN_SLOT,
        sequence: 0,
        outpoint: OutPoint {
            txid: [0x61; 32],
            vout: 0,
        },
        recipient: *sender.0,
        parent_atomic_amount: SETTLED_PARENT_ATOMIC * 3,
    };
    controller
        .apply(Transition::ConnectParent {
            record: parent_record(
                FUNDING_PARENT,
                [0; 32],
                1,
                1,
                None,
                vec![ParentEvent {
                    cursor: Cursor {
                        parent_height: 1,
                        parent_hash: FUNDING_PARENT,
                        event_index: 0,
                    },
                    tag: ParentEventTag::Deposit,
                    payload: funding.encode(),
                }],
                Some(CtipRecord {
                    txid: funding.outpoint.txid,
                    vout: funding.outpoint.vout,
                    value_parent_atomic: funding.parent_atomic_amount,
                    sequence: 0,
                }),
            ),
        })
        .unwrap();

    let settled = settled_request();
    controller
        .apply(Transition::RequestWithdrawal {
            request: settled.clone(),
        })
        .unwrap();
    let succeeded_bundle = construct_network_bundle(0, vec![settled]).unwrap().bundle;
    let succeeded_m6id = transaction_id(&succeeded_bundle.raw_parent_transaction);
    let committed_fee = u64::from_be_bytes(
        succeeded_bundle.raw_parent_transaction[17..25]
            .try_into()
            .unwrap(),
    );
    let payout_value = u64::from_le_bytes(
        succeeded_bundle.raw_parent_transaction[25..33]
            .try_into()
            .unwrap(),
    );
    let success_ctip_value = SETTLED_PARENT_ATOMIC * 3 - payout_value - committed_fee;
    let successful_transaction =
        finalize_blinded_m6(&succeeded_bundle.raw_parent_transaction, success_ctip_value);
    let successful_txid = transaction_id(&successful_transaction);
    authenticate_successful_m6(
        &succeeded_bundle.raw_parent_transaction,
        &successful_transaction,
        SETTLED_PARENT_ATOMIC * 3,
        successful_txid,
        0,
        success_ctip_value,
    )
    .unwrap();
    controller
        .apply(Transition::AddBundle {
            bundle: succeeded_bundle,
        })
        .unwrap();
    controller
        .apply(Transition::ConnectParent {
            record: parent_record(
                SUCCESS_PARENT,
                FUNDING_PARENT,
                2,
                2,
                None,
                vec![
                    ParentEvent {
                        cursor: Cursor {
                            parent_height: 2,
                            parent_hash: SUCCESS_PARENT,
                            event_index: 0,
                        },
                        tag: ParentEventTag::BundleSubmitted,
                        payload: succeeded_m6id.to_vec(),
                    },
                    ParentEvent {
                        cursor: Cursor {
                            parent_height: 2,
                            parent_hash: SUCCESS_PARENT,
                            event_index: 1,
                        },
                        tag: ParentEventTag::BundleSucceeded,
                        payload: [
                            succeeded_m6id.as_slice(),
                            1_u64.to_be_bytes().as_slice(),
                            successful_transaction.as_slice(),
                        ]
                        .concat(),
                    },
                ],
                Some(CtipRecord {
                    txid: successful_txid,
                    vout: 0,
                    value_parent_atomic: success_ctip_value,
                    sequence: 1,
                }),
            ),
        })
        .unwrap();

    let failed = failed_request();
    controller
        .apply(Transition::RequestWithdrawal {
            request: failed.clone(),
        })
        .unwrap();
    let failed_bundle = construct_network_bundle(1, vec![failed]).unwrap().bundle;
    let failed_m6id = transaction_id(&failed_bundle.raw_parent_transaction);
    controller
        .apply(Transition::AddBundle {
            bundle: failed_bundle,
        })
        .unwrap();

    let (plan, settled_id, failed_id, deposit) = lifecycle_plan(sender);
    controller
        .apply(Transition::ConnectParent {
            record: parent_record(
                PARENT_ANCHOR,
                SUCCESS_PARENT,
                3,
                3,
                None,
                vec![
                    ParentEvent {
                        cursor: Cursor {
                            parent_height: 3,
                            parent_hash: PARENT_ANCHOR,
                            event_index: 0,
                        },
                        tag: ParentEventTag::BundleSubmitted,
                        payload: failed_m6id.to_vec(),
                    },
                    ParentEvent {
                        cursor: Cursor {
                            parent_height: 3,
                            parent_hash: PARENT_ANCHOR,
                            event_index: 1,
                        },
                        tag: ParentEventTag::BundleFailed,
                        payload: failed_m6id.to_vec(),
                    },
                    ParentEvent {
                        cursor: Cursor {
                            parent_height: 3,
                            parent_hash: PARENT_ANCHOR,
                            event_index: 2,
                        },
                        tag: ParentEventTag::Deposit,
                        payload: deposit.encode(),
                    },
                ],
                Some(CtipRecord {
                    txid: deposit.outpoint.txid,
                    vout: deposit.outpoint.vout,
                    value_parent_atomic: success_ctip_value + DEPOSIT_PARENT_ATOMIC,
                    sequence: deposit.sequence,
                }),
            ),
        })
        .unwrap();
    let pending = controller.journal().pending_withdrawal_entries().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_id, failed_id);
    (plan, settled_id, failed_id, deposit)
}

fn finalize_blinded_m6(blinded: &[u8], ctip_value: u64) -> Vec<u8> {
    assert_eq!(
        blinded[4], 0,
        "fixture requires a blinded zero-input transaction"
    );
    assert!(
        blinded[5] < 0xfd,
        "fixture output count must use one-byte CompactSize"
    );
    let fee_script_len = usize::from(blinded[14]);
    let payout_outputs = 15 + fee_script_len;
    let mut full = blinded[..4].to_vec();
    full.push(1);
    full.extend_from_slice(&[0x11; 32]);
    full.extend_from_slice(&0_u32.to_le_bytes());
    full.push(0);
    full.extend_from_slice(&u32::MAX.to_le_bytes());
    full.push(blinded[5]);
    full.extend_from_slice(&ctip_value.to_le_bytes());
    full.push(3);
    full.extend_from_slice(&[0xb4, 0x00, 0x06]);
    full.extend_from_slice(&blinded[payout_outputs..]);
    full
}

fn build_lifecycle_candidate<N>(
    factory: &reth_ethereum::provider::ProviderFactory<N>,
    spec: Arc<ChainSpec>,
    controller: &JournalStore,
    key_pair: &secp256k1::Keypair,
    plan: ExecutionPlan,
    destination_byte: u8,
    beneficiary_byte: u8,
) -> (PersistedCandidate, [u8; 32])
where
    N: reth_ethereum::provider::providers::ProviderNodeTypes<
            Primitives = reth_ethereum::EthPrimitives,
            ChainSpec = ChainSpec,
        > + 'static,
{
    let witness = capture_candidate_execution_witness(controller, PARENT_ANCHOR).unwrap();
    let sender = public_key_to_address(key_pair.public_key());
    let destination = p2wpkh(destination_byte);
    let signed = sign_tx_with_key_pair(
        *key_pair,
        Transaction::Legacy(TxLegacy {
            chain_id: Some(EVM_CHAIN_ID),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 500_000,
            to: TxKind::Call(Address::from(WITHDRAWAL_PORTAL_ADDRESS)),
            value: U256::from(PORTAL_REQUEST_WEI),
            input: request_calldata(&destination),
        }),
    )
    .try_into_recovered()
    .unwrap();
    assert_eq!(signed.signer(), sender);
    let request = WithdrawalRequest {
        evm_block_number: 1,
        transaction_index: 0,
        evm_tx_hash: signed.tx_hash().0,
        evm_log_index: 0,
        requester: *sender.0,
        parent_destination: destination,
        parent_atomic_amount: u64::try_from(
            PORTAL_REQUEST_WEI / u128::from(WEI_PER_PARENT_ATOMIC_UNIT),
        )
        .unwrap(),
        max_parent_fee: 285,
    };
    let request_id = request.id().unwrap();
    let mut final_pending = witness.pending_withdrawals.clone();
    final_pending.push(PendingWithdrawalEntry {
        request_id,
        amount_wei: U256::from(PORTAL_REQUEST_WEI).to_be_bytes(),
    });
    final_pending.sort_by_key(|entry| entry.request_id);
    let withdrawal_root = pending_withdrawals_root(&final_pending).unwrap();
    let drivechain_root = DrivechainMetadataV3 {
        slot: BMM_SIDECHAIN_SLOT,
        previous_parent_height: witness.parent_anchor_height,
        previous_parent_hash: witness.parent_anchor_hash,
        current_cursor: witness.current_cursor,
        parent_events_root: witness.parent_events_root,
        pending_withdrawals_root: withdrawal_root,
        candidate_execution_witness_root: witness.root().unwrap(),
        active_m6id: None,
    }
    .drivechain_root();
    let sidecar = DrivechainBlockSidecar {
        protocol_version: BMM_SIDECAR_VERSION,
        parent_anchor: PARENT_ANCHOR,
        drivechain_root,
        system_operations_root: plan.batch.root().unwrap(),
        withdrawal_root,
        active_m6id: None,
    };

    let provider = factory.latest().unwrap();
    let mut state = State::builder()
        .with_database(StateProviderDatabase::new(provider.as_ref()))
        .with_bundle_update()
        .build();
    let parent = spec.sealed_genesis_header();
    let evm = EthEvmConfig::new(spec);
    let mut builder = evm
        .builder_for_next_block(
            &mut state,
            &parent,
            NextBlockEnvAttributes {
                timestamp: 1_750_000_003,
                suggested_fee_recipient: Address::repeat_byte(beneficiary_byte),
                prev_randao: B256::from(parent_prev_randao(PARENT_ANCHOR, 3)),
                gas_limit: 30_000_000,
                parent_beacon_block_root: Some(B256::ZERO),
                withdrawals: Some(Default::default()),
                extra_data: Bytes::copy_from_slice(&drivechain_root),
                slot_number: None,
            },
        )
        .unwrap();
    builder.apply_pre_execution_changes().unwrap();
    apply_authenticated_settlements(
        builder.evm_mut().db_mut(),
        BMM_SIDECHAIN_SLOT,
        PARENT_ANCHOR,
        &plan,
    )
    .unwrap();
    apply_authenticated_deposits(
        builder.evm_mut().db_mut(),
        BMM_SIDECHAIN_SLOT,
        PARENT_ANCHOR,
        &plan,
    )
    .unwrap();
    builder.execute_transaction(signed).unwrap();
    let receipt = &builder.executor().receipts()[0];
    assert!(receipt.success);
    let log = &receipt.logs[0];
    let authenticated = AuthenticatedPortalLog {
        chain_id: EVM_CHAIN_ID,
        evm_block_number: 1,
        transaction_index: 0,
        evm_tx_hash: request.evm_tx_hash,
        evm_log_index: 0,
        contract_address: *log.address.0,
        receipt_succeeded: receipt.success,
        topics: log.data.topics().iter().map(|topic| topic.0).collect(),
        data: log.data.data.to_vec(),
    };
    let extracted = apply_portal_requests(
        builder.evm_mut().db_mut(),
        &[authenticated],
        U256::from(witness.preexisting_reserved_wei().unwrap()),
    )
    .unwrap();
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].request_id, request_id);

    let outcome = builder.finish(provider.as_ref(), None).unwrap();
    let bytes = alloy_rlp::encode(outcome.block.sealed_block());
    let hash = outcome.block.hash().0;
    let block = CanonicalBlockRecord {
        metadata_version: Some(BMM_METADATA_VERSION),
        head: CanonicalHead {
            hash,
            number: 1,
            state_root: outcome.block.state_root.0,
            receipts_root: outcome.block.receipts_root.0,
        },
        parent_hash: parent.hash().0,
        sidecar: Some(sidecar.clone()),
    };
    (
        PersistedCandidate {
            metadata_version: BMM_METADATA_VERSION,
            candidate: drivechain_controller::journal::CandidateRecord {
                hash,
                parent_evm_hash: [0; 32],
                number: 1,
                parent_anchor: PARENT_ANCHOR,
                sidecar,
            },
            block,
            execution_plan: plan,
            execution_witness: witness,
            canonical_block_bytes_sha256: Sha256::digest(&bytes).into(),
            canonical_block_bytes: bytes,
        },
        request_id,
    )
}

type PersistentFactory = ProviderFactory<MockNodeTypesWithDB<DatabaseEnv>>;

fn open_persistent_factory(root: &Path, spec: Arc<ChainSpec>) -> PersistentFactory {
    let static_files = root.join("static_files");
    let rocksdb = root.join("rocksdb");
    fs::create_dir_all(&static_files).unwrap();
    let database = init_db(root.join("db"), DatabaseArguments::test()).unwrap();
    ProviderFactory::new(
        database,
        spec,
        StaticFileProvider::read_write(static_files).unwrap(),
        RocksDBBuilder::new(rocksdb)
            .with_default_tables()
            .build()
            .unwrap(),
        reth_ethereum::tasks::Runtime::test(),
    )
    .unwrap()
}

fn deterministic_key_pair() -> secp256k1::Keypair {
    let context = secp256k1::Secp256k1::new();
    let secret = secp256k1::SecretKey::from_byte_array(&[7; 32]).unwrap();
    secp256k1::Keypair::from_secret_key(&context, &secret)
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct CandidateIdentity {
    hash: [u8; 32],
    parent_hash: [u8; 32],
    state_root: [u8; 32],
    receipts_root: [u8; 32],
    drivechain_root: [u8; 32],
    witness_root: [u8; 32],
    pending_root: [u8; 32],
    bytes_sha256: [u8; 32],
    bytes_len: usize,
}

impl CandidateIdentity {
    fn from_candidate(candidate: &PersistedCandidate) -> Self {
        Self {
            hash: candidate.candidate.hash,
            parent_hash: candidate.block.parent_hash,
            state_root: candidate.block.head.state_root,
            receipts_root: candidate.block.head.receipts_root,
            drivechain_root: candidate.candidate.sidecar.drivechain_root,
            witness_root: candidate.execution_witness.root().unwrap(),
            pending_root: candidate.candidate.sidecar.withdrawal_root,
            bytes_sha256: candidate.canonical_block_bytes_sha256,
            bytes_len: candidate.canonical_block_bytes.len(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AssembledNodeSummary {
    candidate_a: CandidateIdentity,
    candidate_b: Option<CandidateIdentity>,
    request_a: [u8; 32],
    request_b: Option<[u8; 32]>,
    settled_id: [u8; 32],
    failed_id: [u8; 32],
    generation_a: Option<u64>,
    commitment_a: Option<[u8; 32]>,
    generation_b: Option<u64>,
    commitment_b: Option<[u8; 32]>,
    supply_after_import: Option<SupplySnapshot>,
    sender_balance_after_import: Option<U256>,
}

fn summary_path(root: &Path) -> PathBuf {
    root.join("assembled-summary.json")
}

fn write_summary(root: &Path, summary: &AssembledNodeSummary) {
    let bytes = serde_json::to_vec(summary).unwrap();
    let temporary = root.join("assembled-summary.json.tmp");
    fs::write(&temporary, bytes).unwrap();
    fs::rename(temporary, summary_path(root)).unwrap();
}

fn read_summary(root: &Path) -> AssembledNodeSummary {
    serde_json::from_slice(&fs::read(summary_path(root)).unwrap()).unwrap()
}

struct DeterministicParentAdapter;

impl StockEnforcerBmm for DeterministicParentAdapter {
    fn submit_bid<'a>(&'a mut self, request: &'a BidRequest) -> BidFuture<'a> {
        Box::pin(async move {
            let mut hasher = Sha256::new();
            hasher.update(b"evmdc/test-parent-adapter/v1\0");
            hasher.update(request.candidate_hash);
            hasher.update(request.side_height.to_be_bytes());
            hasher.update(request.value_parent_atomic.to_be_bytes());
            hasher.update(request.previous_side_hash);
            Ok(hasher.finalize().into())
        })
    }
}

fn bid(node: &mut PersistentLiveNode<'_, MockNodeTypesWithDB<DatabaseEnv>>, hash: [u8; 32]) {
    let request = BidRequest {
        candidate_hash: hash,
        side_height: 1,
        value_parent_atomic: 1_000,
        previous_side_hash: [0; 32],
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime
        .block_on(node.submit_bid(&mut DeterministicParentAdapter, request))
        .unwrap();
}

fn assert_candidate_identity(candidate: &PersistedCandidate, expected: &CandidateIdentity) {
    candidate.validate().unwrap();
    assert_eq!(&CandidateIdentity::from_candidate(candidate), expected);
}

fn assert_imported_state(
    factory: &PersistentFactory,
    node: &PersistentLiveNode<'_, MockNodeTypesWithDB<DatabaseEnv>>,
    candidate: &PersistedCandidate,
    identity: &CandidateIdentity,
    request_id: [u8; 32],
    failed_id: [u8; 32],
    sender: Address,
) -> (SupplySnapshot, U256) {
    assert_candidate_identity(candidate, identity);
    assert_eq!(node.canonical().canonical_head(), &candidate.block.head);
    assert_eq!(
        node.canonical().canonical_sidecar(1),
        candidate.block.sidecar.as_ref()
    );
    let pending = node
        .controller()
        .journal()
        .pending_withdrawal_entries()
        .unwrap();
    assert_eq!(pending.len(), 2);
    assert!(pending.iter().any(|entry| entry.request_id == failed_id));
    assert!(pending.iter().any(|entry| entry.request_id == request_id));
    assert_eq!(
        pending_withdrawals_root(&pending).unwrap(),
        identity.pending_root
    );

    let rehydrated = EthereumExecutedBlockRehydrator::new(factory, environment_config())
        .rehydrate(candidate)
        .unwrap();
    assert_eq!(
        alloy_rlp::encode(rehydrated.executed.recovered_block().sealed_block()),
        candidate.canonical_block_bytes
    );
    let header = factory.header_by_number(1).unwrap().unwrap();
    assert_eq!(header.hash_slow().0, identity.hash);
    assert_eq!(header.parent_hash.0, identity.parent_hash);
    assert_eq!(header.state_root.0, identity.state_root);
    assert_eq!(header.receipts_root.0, identity.receipts_root);
    assert_eq!(header.extra_data.as_ref(), identity.drivechain_root);

    let provider = factory.latest().unwrap();
    let mut state = StateProviderDatabase::new(provider.as_ref());
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(settled_request().id().unwrap()),
            )
            .unwrap(),
        U256::ZERO
    );
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(failed_id),
            )
            .unwrap(),
        U256::from(FAILED_REQUEST_WEI)
    );
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(request_id),
            )
            .unwrap(),
        U256::from(PORTAL_REQUEST_WEI)
    );
    (
        node.controller().journal().supply(),
        state.basic(sender).unwrap().unwrap().balance,
    )
}

fn parent_a(candidate_hash: [u8; 32]) -> ParentRecord {
    parent_record(
        COMMITTING_PARENT_A,
        PARENT_ANCHOR,
        4,
        4,
        Some(candidate_hash),
        Vec::new(),
        None,
    )
}

fn parent_b(candidate_hash: [u8; 32]) -> ParentRecord {
    parent_record(
        COMMITTING_PARENT_B,
        PARENT_ANCHOR,
        4,
        5,
        Some(candidate_hash),
        Vec::new(),
        None,
    )
}

#[cfg(all(unix, feature = "process-harness"))]
fn assembled_worker(root: &Path, mode: &str) {
    let key_pair = deterministic_key_pair();
    let sender = public_key_to_address(key_pair.public_key());
    let spec = chain_spec(sender);
    let factory = open_persistent_factory(&root.join("reth"), spec.clone());
    if factory.block_hash(0).unwrap().is_none() {
        save_genesis(&factory, spec.clone());
    }
    let paths = PersistentLiveNodePaths::new(root.join("node"));
    fs::create_dir_all(paths.controller.parent().unwrap()).unwrap();
    let manifest = "metadata-v3-assembled-node";

    match mode {
        "prepare-a" => {
            let mut controller =
                JournalStore::open(&paths.controller, manifest, BMM_SIDECHAIN_SLOT).unwrap();
            let (plan, settled_id, failed_id, _) =
                initialize_lifecycle_controller(&mut controller, sender);
            let (candidate_a, request_a) =
                build_lifecycle_candidate(&factory, spec, &controller, &key_pair, plan, 0x11, 0x41);
            write_summary(
                root,
                &AssembledNodeSummary {
                    candidate_a: CandidateIdentity::from_candidate(&candidate_a),
                    candidate_b: None,
                    request_a,
                    request_b: None,
                    settled_id,
                    failed_id,
                    generation_a: None,
                    commitment_a: None,
                    generation_b: None,
                    commitment_b: None,
                    supply_after_import: None,
                    sender_balance_after_import: None,
                },
            );
            drop(controller);
            let (mut node, recovery) =
                PersistentLiveNode::open(&factory, &paths, manifest, environment_config()).unwrap();
            assert_eq!(recovery, Default::default());
            node.prepare_candidate(candidate_a).unwrap();
            panic!("candidate persistence hook did not stop the worker");
        }
        "import-a" => {
            let mut summary = read_summary(root);
            let (mut node, recovery) =
                PersistentLiveNode::open(&factory, &paths, manifest, environment_config()).unwrap();
            assert_eq!(
                recovery.candidate_registrations,
                vec![summary.candidate_a.hash]
            );
            let (plan, _, _, _) = lifecycle_plan(sender);
            let (candidate_b, request_b) = build_lifecycle_candidate(
                &factory,
                spec,
                node.controller(),
                &key_pair,
                plan,
                0x22,
                0x42,
            );
            summary.candidate_b = Some(CandidateIdentity::from_candidate(&candidate_b));
            summary.request_b = Some(request_b);
            write_summary(root, &summary);
            assert_eq!(
                node.prepare_candidate(candidate_b).unwrap(),
                PrepareOutcome::Prepared
            );
            bid(&mut node, summary.candidate_a.hash);
            bid(&mut node, summary.candidate_b.as_ref().unwrap().hash);
            node.accept_parent(parent_a(summary.candidate_a.hash))
                .unwrap();
            panic!("canonical persistence hook did not stop the worker");
        }
        "recover-a" => {
            let mut summary = read_summary(root);
            let (mut node, recovery) =
                PersistentLiveNode::open(&factory, &paths, manifest, environment_config()).unwrap();
            assert_eq!(recovery.canonical, Some(CommitOutcome::Recovered));
            assert_eq!(
                node.accept_parent(parent_a(summary.candidate_a.hash))
                    .unwrap(),
                ParentAcceptance::Canonicalized(CommitOutcome::AlreadyApplied)
            );
            let candidate = node
                .bmm()
                .candidate(summary.candidate_a.hash)
                .unwrap()
                .clone();
            let (supply, balance) = assert_imported_state(
                &factory,
                &node,
                &candidate,
                &summary.candidate_a,
                summary.request_a,
                summary.failed_id,
                sender,
            );
            summary.generation_a = Some(node.controller().generation());
            summary.commitment_a = Some(node.controller().journal().commitment().unwrap());
            summary.supply_after_import = Some(supply);
            summary.sender_balance_after_import = Some(balance);
            write_summary(root, &summary);
        }
        "reorg" => {
            let summary = read_summary(root);
            let candidate_b = summary.candidate_b.as_ref().unwrap();
            let (mut node, recovery) =
                PersistentLiveNode::open(&factory, &paths, manifest, environment_config()).unwrap();
            assert_eq!(recovery.canonical, None);
            assert_eq!(
                node.controller().generation(),
                summary.generation_a.unwrap()
            );
            assert_eq!(
                node.controller().journal().commitment().unwrap(),
                summary.commitment_a.unwrap()
            );

            let generation = node.controller().generation();
            let head = node.canonical().canonical_head().clone();
            let mut stale = parent_b(candidate_b.hash);
            stale.previous_hash = [0xee; 32];
            assert!(node.accept_parent(stale).is_err());
            assert_eq!(node.controller().generation(), generation);
            assert_eq!(node.canonical().canonical_head(), &head);
            assert!(
                node.replace_parent_branch(
                    &[([0xff; 32], vec![0xdd])],
                    &[parent_b(candidate_b.hash)],
                    CanonicalHead {
                        hash: spec.genesis_hash().0,
                        number: 0,
                        state_root: spec.genesis_header().state_root.0,
                        receipts_root: spec.genesis_header().receipts_root.0,
                    },
                )
                .is_err()
            );
            assert_eq!(node.controller().generation(), generation);
            assert_eq!(node.canonical().canonical_head(), &head);
            node.replace_parent_branch(
                &[(COMMITTING_PARENT_A, vec![0xdd])],
                &[parent_b(candidate_b.hash)],
                CanonicalHead {
                    hash: spec.genesis_hash().0,
                    number: 0,
                    state_root: spec.genesis_header().state_root.0,
                    receipts_root: spec.genesis_header().receipts_root.0,
                },
            )
            .unwrap();
            panic!("canonical unwind hook did not stop the worker");
        }
        "recover-unwind-import-b" => {
            let mut summary = read_summary(root);
            let candidate_b = summary.candidate_b.as_ref().unwrap().clone();
            let request_b = summary.request_b.unwrap();
            let (mut node, recovery) =
                PersistentLiveNode::open(&factory, &paths, manifest, environment_config()).unwrap();
            assert_eq!(recovery.canonical, Some(CommitOutcome::Recovered));
            assert_eq!(
                node.accept_parent(parent_b(candidate_b.hash)).unwrap(),
                ParentAcceptance::Canonicalized(CommitOutcome::Applied)
            );
            let candidate = node.bmm().candidate(candidate_b.hash).unwrap().clone();
            let (supply, balance) = assert_imported_state(
                &factory,
                &node,
                &candidate,
                &candidate_b,
                request_b,
                summary.failed_id,
                sender,
            );
            assert_eq!(Some(supply), summary.supply_after_import);
            assert_eq!(Some(balance), summary.sender_balance_after_import);
            summary.generation_b = Some(node.controller().generation());
            summary.commitment_b = Some(node.controller().journal().commitment().unwrap());
            write_summary(root, &summary);
        }
        "verify-b" => {
            let summary = read_summary(root);
            let candidate_b = summary.candidate_b.as_ref().unwrap();
            let (mut node, recovery) =
                PersistentLiveNode::open(&factory, &paths, manifest, environment_config()).unwrap();
            assert_eq!(recovery, Default::default());
            assert_eq!(
                node.controller().generation(),
                summary.generation_b.unwrap()
            );
            assert_eq!(
                node.controller().journal().commitment().unwrap(),
                summary.commitment_b.unwrap()
            );
            let candidate = node.bmm().candidate(candidate_b.hash).unwrap().clone();
            let (supply, balance) = assert_imported_state(
                &factory,
                &node,
                &candidate,
                candidate_b,
                summary.request_b.unwrap(),
                summary.failed_id,
                sender,
            );
            assert_eq!(Some(supply), summary.supply_after_import);
            assert_eq!(Some(balance), summary.sender_balance_after_import);

            let before_generation = node.controller().generation();
            let before_head = node.canonical().canonical_head().clone();
            let variants = [
                {
                    let mut value = candidate.clone();
                    value.metadata_version = 1;
                    value.block.metadata_version = Some(1);
                    value
                },
                {
                    let mut value = candidate.clone();
                    value.metadata_version = 9;
                    value.block.metadata_version = Some(9);
                    value
                },
                {
                    let mut value = candidate.clone();
                    value.metadata_version = 1;
                    value
                },
                {
                    let mut value = candidate.clone();
                    value.block.metadata_version = None;
                    value
                },
                {
                    let mut value = candidate.clone();
                    value.execution_witness.parent_anchor_timestamp += 1;
                    value
                },
                {
                    let mut value = candidate.clone();
                    value.candidate.sidecar.drivechain_root[0] ^= 1;
                    value
                },
            ];
            for variant in variants {
                assert!(node.prepare_candidate(variant).is_err());
                assert_eq!(node.controller().generation(), before_generation);
                assert_eq!(node.canonical().canonical_head(), &before_head);
            }
            let mut missing: serde_json::Value = serde_json::to_value(candidate.clone()).unwrap();
            missing.as_object_mut().unwrap().remove("execution_witness");
            assert!(serde_json::from_value::<PersistedCandidate>(missing).is_err());
            assert_eq!(node.controller().generation(), before_generation);
            assert_eq!(node.canonical().canonical_head(), &before_head);

            for (index, capabilities) in [
                PersistentNodeCapabilities {
                    producer_metadata: None,
                    importer_metadata: Some(2),
                },
                PersistentNodeCapabilities {
                    producer_metadata: Some(2),
                    importer_metadata: None,
                },
                PersistentNodeCapabilities {
                    producer_metadata: Some(1),
                    importer_metadata: Some(2),
                },
                PersistentNodeCapabilities {
                    producer_metadata: Some(9),
                    importer_metadata: Some(9),
                },
            ]
            .into_iter()
            .enumerate()
            {
                let incompatible =
                    PersistentLiveNodePaths::new(root.join(format!("incompatible-{index}")));
                assert!(matches!(
                    PersistentLiveNode::open_with_capabilities(
                        &factory,
                        &incompatible,
                        manifest,
                        environment_config(),
                        capabilities,
                    ),
                    Err(PersistentLiveNodeError::Capability)
                ));
                assert!(!incompatible.controller.exists());
                assert!(!incompatible.canonical.exists());
                assert!(!incompatible.bmm.exists());
            }
            assert_eq!(
                metadata_compatibility(MetadataCompatibilityInput {
                    producer_capability: Some(2),
                    importer_capability: Some(2),
                    candidate_version: Some(2),
                    canonical_record_version: Some(2),
                    genesis: false,
                }),
                MetadataCompatibility::RejectLegacy
            );
        }
        _ => panic!("unknown assembled worker mode"),
    }
}

#[cfg(all(unix, feature = "process-harness"))]
fn spawn_assembled_worker(
    root: &Path,
    mode: &str,
    pause: Option<(&str, &str, &Path)>,
) -> std::process::Child {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .arg("--ignored")
        .arg("--exact")
        .arg("assembled_persistent_node_worker")
        .arg("--test-threads=1")
        .arg("--nocapture")
        .env("EVMD_ASSEMBLED_ROOT", root)
        .env("EVMD_ASSEMBLED_MODE", mode)
        .env_remove("EVMD_BMM_KILL_BOUNDARY")
        .env_remove("EVMD_BMM_KILL_MARKER")
        .env_remove("EVMD_CANONICAL_KILL_BOUNDARY")
        .env_remove("EVMD_CANONICAL_KILL_MARKER")
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some((boundary_variable, boundary, marker)) = pause {
        command.env(boundary_variable, boundary);
        let marker_variable = if boundary_variable == "EVMD_BMM_KILL_BOUNDARY" {
            "EVMD_BMM_KILL_MARKER"
        } else {
            "EVMD_CANONICAL_KILL_MARKER"
        };
        command.env(marker_variable, marker);
    }
    command.spawn().unwrap()
}

#[cfg(all(unix, feature = "process-harness"))]
fn kill_at_checkpoint(root: &Path, mode: &str, boundary_variable: &str, boundary: &str) {
    let marker = root.join(format!("{mode}-{boundary}.checkpoint"));
    let mut child =
        spawn_assembled_worker(root, mode, Some((boundary_variable, boundary, &marker)));
    let deadline = Instant::now() + Duration::from_secs(60);
    while !marker.exists() {
        assert!(Instant::now() < deadline, "worker did not reach {boundary}");
        assert!(
            child.try_wait().unwrap().is_none(),
            "worker exited before {boundary}"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let status = Command::new("/bin/kill")
        .arg("-KILL")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(!child.wait().unwrap().success());
    eprintln!("ASSEMBLED_CHECKPOINT mode={mode} boundary={boundary} killed=true");
}

#[cfg(all(unix, feature = "process-harness"))]
fn run_assembled_worker(root: &Path, mode: &str) {
    let status = spawn_assembled_worker(root, mode, None).wait().unwrap();
    assert!(status.success(), "assembled worker {mode} failed");
    eprintln!("ASSEMBLED_CHECKPOINT mode={mode} complete=true");
}

#[cfg(all(unix, feature = "process-harness"))]
#[test]
#[ignore = "child worker invoked by assembled_persistent_node_process_lifecycle"]
fn assembled_persistent_node_worker() {
    let root = PathBuf::from(std::env::var("EVMD_ASSEMBLED_ROOT").unwrap());
    let mode = std::env::var("EVMD_ASSEMBLED_MODE").unwrap();
    assembled_worker(&root, &mode);
}

#[cfg(all(unix, feature = "process-harness"))]
#[test]
fn assembled_persistent_node_process_lifecycle() {
    let root = std::env::temp_dir().join(format!(
        "evmdc-assembled-persistent-node-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir(&root).unwrap();
    kill_at_checkpoint(
        &root,
        "prepare-a",
        "EVMD_BMM_KILL_BOUNDARY",
        "after_candidate_persist",
    );
    kill_at_checkpoint(
        &root,
        "import-a",
        "EVMD_CANONICAL_KILL_BOUNDARY",
        "after_database_mark",
    );
    run_assembled_worker(&root, "recover-a");
    kill_at_checkpoint(
        &root,
        "reorg",
        "EVMD_CANONICAL_KILL_BOUNDARY",
        "after_database_mark",
    );
    run_assembled_worker(&root, "recover-unwind-import-b");
    run_assembled_worker(&root, "verify-b");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn concrete_rehydrator_is_restart_stable_fail_closed_and_importable() {
    let key_pair = generators::generate_key(&mut generators::rng());
    let sender = public_key_to_address(key_pair.public_key());
    let spec = chain_spec(sender);
    let factory = create_test_provider_factory_with_chain_spec(spec.clone());
    save_genesis(&factory, spec.clone());

    let directory = std::env::temp_dir().join(format!("evmdc-rehydrator-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).unwrap();
    let mut controller =
        JournalStore::open(directory.join("controller.json"), "manifest-v1", 6).unwrap();
    controller
        .apply(Transition::ConnectParent { record: parent() })
        .unwrap();
    let candidate = build_candidate(&factory, spec, &controller, &key_pair);
    candidate.validate().unwrap();

    let before_number = factory.last_block_number().unwrap();
    let before_hash = factory.block_hash(before_number).unwrap();
    let first = EthereumExecutedBlockRehydrator::new(&factory, environment_config())
        .rehydrate(&candidate)
        .unwrap();
    let second = EthereumExecutedBlockRehydrator::new(&factory, environment_config())
        .rehydrate(&candidate)
        .unwrap();
    assert_eq!(first.executed, second.executed);
    assert_eq!(first.portal_requests, second.portal_requests);
    assert_eq!(factory.last_block_number().unwrap(), before_number);
    assert_eq!(factory.block_hash(before_number).unwrap(), before_hash);

    let mut trailing = candidate.clone();
    trailing.canonical_block_bytes.push(0);
    trailing.canonical_block_bytes_sha256 = Sha256::digest(&trailing.canonical_block_bytes).into();
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&factory, environment_config()).rehydrate(&trailing),
        Err(RethRehydrationError::BlockEncoding)
    ));
    let mut malformed = candidate.clone();
    malformed.canonical_block_bytes[0] ^= 0xff;
    malformed.canonical_block_bytes_sha256 =
        Sha256::digest(&malformed.canonical_block_bytes).into();
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&factory, environment_config()).rehydrate(&malformed),
        Err(RethRehydrationError::BlockEncoding)
    ));
    let mut bytes_hash_mismatch = candidate.clone();
    bytes_hash_mismatch.canonical_block_bytes.push(0);
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&factory, environment_config())
            .rehydrate(&bytes_hash_mismatch),
        Err(RethRehydrationError::Candidate(_))
    ));
    let mut altered_plan = candidate.clone();
    altered_plan.execution_plan.batch.parent_hash[0] ^= 1;
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&factory, environment_config())
            .rehydrate(&altered_plan),
        Err(RethRehydrationError::Candidate(_))
    ));
    let mut altered_sidecar = candidate.clone();
    altered_sidecar.candidate.sidecar.withdrawal_root[0] ^= 1;
    altered_sidecar
        .block
        .sidecar
        .as_mut()
        .unwrap()
        .withdrawal_root[0] ^= 1;
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&factory, environment_config())
            .rehydrate(&altered_sidecar),
        Err(RethRehydrationError::Candidate(_))
    ));
    let mut wrong_root = candidate.clone();
    wrong_root.block.head.state_root[0] ^= 1;
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&factory, environment_config()).rehydrate(&wrong_root),
        Err(RethRehydrationError::ReconstructedMismatch)
    ));
    let mut witness_tamper = candidate.clone();
    witness_tamper.execution_witness.parent_anchor_timestamp += 1;
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&factory, environment_config())
            .rehydrate(&witness_tamper),
        Err(RethRehydrationError::Candidate(_))
    ));
    assert_eq!(factory.last_block_number().unwrap(), before_number);

    let missing_parent_factory = create_test_provider_factory_with_chain_spec(chain_spec(sender));
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&missing_parent_factory, environment_config())
            .rehydrate(&candidate),
        Err(RethRehydrationError::MissingParent)
    ));
    let mismatched_state_spec = chain_spec(sender);
    let mismatched_state_factory =
        create_test_provider_factory_with_chain_spec(mismatched_state_spec.clone());
    save_genesis_block(&mismatched_state_factory, mismatched_state_spec);
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&mismatched_state_factory, environment_config())
            .rehydrate(&candidate),
        Err(RethRehydrationError::ParentStateMismatch)
    ));

    let mut database = RethCanonicalDatabase::new(&factory);
    let rehydrator = EthereumExecutedBlockRehydrator::new(&factory, environment_config());
    let mut stager = RethCandidateStager::new(rehydrator);
    stager
        .rehydrate_and_stage(&mut database, &candidate)
        .unwrap();
    database
        .apply_canonical_mutation(&CanonicalMutation::Import {
            block: candidate.block.clone(),
        })
        .unwrap();
    assert_eq!(factory.last_block_number().unwrap(), 1);
    let canonical_restart = EthereumExecutedBlockRehydrator::new(&factory, environment_config())
        .rehydrate(&candidate)
        .unwrap();
    assert_eq!(canonical_restart.executed, first.executed);
    assert_eq!(canonical_restart.portal_requests, first.portal_requests);

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn real_transaction_candidate_is_persisted_before_bid_and_ambiguous_after_restart() {
    let key_pair = generators::generate_key(&mut generators::rng());
    let sender = public_key_to_address(key_pair.public_key());
    let spec = chain_spec(sender);
    let factory = create_test_provider_factory_with_chain_spec(spec.clone());
    save_genesis(&factory, spec);

    let directory = std::env::temp_dir().join(format!(
        "evmdc-real-candidate-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&directory).unwrap();
    let controller_path = directory.join("controller.json");
    let bmm_path = directory.join("bmm.json");
    let mut controller =
        JournalStore::open(&controller_path, "manifest-v1", BMM_SIDECHAIN_SLOT).unwrap();
    controller
        .apply(Transition::ConnectParent { record: parent() })
        .unwrap();
    let plan = ExecutionPlan {
        batch: SystemOperationBatch {
            parent_hash: PARENT_ANCHOR,
            operations: Vec::new(),
        },
        settlements: Vec::new(),
    };
    let target = Address::repeat_byte(0x45);
    let signed = sign_tx_with_key_pair(
        key_pair,
        Transaction::Legacy(TxLegacy {
            chain_id: Some(EVM_CHAIN_ID),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 50_000,
            to: TxKind::Call(target),
            value: U256::from(1),
            input: Bytes::new(),
        }),
    )
    .try_into_recovered()
    .unwrap();
    let transaction_hash = signed.tx_hash().0;
    let candidate = build_production_candidate(
        &factory,
        &controller,
        environment_config(),
        plan.clone(),
        Address::repeat_byte(0x44),
        vec![signed],
    )
    .unwrap();
    let rehydrated = EthereumExecutedBlockRehydrator::new(&factory, environment_config())
        .rehydrate(&candidate)
        .unwrap();
    assert_eq!(
        rehydrated
            .executed
            .recovered_block()
            .body()
            .transactions
            .len(),
        1
    );
    assert_eq!(
        rehydrated.executed.recovered_block().body().transactions[0]
            .tx_hash()
            .0,
        transaction_hash
    );
    assert_eq!(
        rehydrated.executed.execution_output.result.receipts.len(),
        1
    );
    assert!(rehydrated.executed.execution_output.result.receipts[0].status());

    let wrong_chain = sign_tx_with_key_pair(
        key_pair,
        Transaction::Legacy(TxLegacy {
            chain_id: Some(EVM_CHAIN_ID + 1),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 50_000,
            to: TxKind::Call(target),
            value: U256::from(1),
            input: Bytes::new(),
        }),
    )
    .try_into_recovered()
    .unwrap();
    assert!(matches!(
        build_production_candidate(
            &factory,
            &controller,
            environment_config(),
            plan.clone(),
            Address::repeat_byte(0x44),
            vec![wrong_chain],
        ),
        Err(drivechain_reth::candidate_builder::CandidateBuildError::TransactionPolicy(_))
    ));
    let portal_transaction = sign_tx_with_key_pair(
        key_pair,
        Transaction::Legacy(TxLegacy {
            chain_id: Some(EVM_CHAIN_ID),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 500_000,
            to: TxKind::Call(Address::from(WITHDRAWAL_PORTAL_ADDRESS)),
            value: U256::from(PORTAL_REQUEST_WEI),
            input: request_calldata(&p2wpkh(0x46)),
        }),
    )
    .try_into_recovered()
    .unwrap();
    let portal_candidate = build_production_candidate(
        &factory,
        &controller,
        environment_config(),
        plan,
        Address::repeat_byte(0x44),
        vec![portal_transaction],
    )
    .unwrap();
    let portal_rehydrated = EthereumExecutedBlockRehydrator::new(&factory, environment_config())
        .rehydrate(&portal_candidate)
        .unwrap();
    assert_eq!(portal_rehydrated.portal_requests.len(), 1);
    assert_eq!(
        portal_rehydrated.portal_requests[0].parent_destination,
        p2wpkh(0x46)
    );

    let (mut bmm, registrations) =
        BmmStore::open(&bmm_path, "manifest-v1", &mut controller).unwrap();
    assert!(registrations.is_empty());
    assert_eq!(
        bmm.prepare_candidate(&mut controller, candidate.clone())
            .unwrap(),
        PrepareOutcome::Prepared
    );
    assert_eq!(bmm.candidate(candidate.candidate.hash), Some(&candidate));
    let request = BidRequest {
        candidate_hash: candidate.candidate.hash,
        side_height: 1,
        value_parent_atomic: 1,
        previous_side_hash: [0; 32],
    };
    assert_eq!(
        bmm.begin_bid(&mut controller, request.clone()).unwrap(),
        drivechain_reth::bmm::BidIntentOutcome::Ready
    );
    drop(bmm);
    drop(controller);

    let mut restarted_controller =
        JournalStore::open(&controller_path, "manifest-v1", BMM_SIDECHAIN_SLOT).unwrap();
    let (mut restarted, _) =
        BmmStore::open(&bmm_path, "manifest-v1", &mut restarted_controller).unwrap();
    assert_eq!(
        restarted.candidate(candidate.candidate.hash),
        Some(&candidate)
    );
    assert!(matches!(
        restarted.begin_bid(&mut restarted_controller, request),
        Err(drivechain_reth::bmm::BmmError::AmbiguousBidSubmission)
    ));
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn execution_plan_uses_exact_canonical_event_cursor_without_skips_or_replays() {
    let directory = std::env::temp_dir().join(format!(
        "evmdc-plan-cursor-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&directory).unwrap();
    let mut controller =
        JournalStore::open(directory.join("controller.json"), "manifest-v1", 6).unwrap();
    let first = Deposit {
        slot: 6,
        sequence: 0,
        outpoint: OutPoint {
            txid: [1; 32],
            vout: 0,
        },
        recipient: [0x11; 20],
        parent_atomic_amount: 100,
    };
    let first_cursor = Cursor {
        parent_height: 1,
        parent_hash: [0xa1; 32],
        event_index: 0,
    };
    controller
        .apply(Transition::ConnectParent {
            record: parent_record(
                [0xa1; 32],
                [0; 32],
                1,
                1,
                None,
                vec![ParentEvent {
                    cursor: first_cursor,
                    tag: ParentEventTag::Deposit,
                    payload: first.encode(),
                }],
                Some(CtipRecord {
                    txid: first.outpoint.txid,
                    vout: 0,
                    value_parent_atomic: 100,
                    sequence: 0,
                }),
            ),
        })
        .unwrap();
    let second = Deposit {
        slot: 6,
        sequence: 1,
        outpoint: OutPoint {
            txid: [2; 32],
            vout: 0,
        },
        recipient: [0x22; 20],
        parent_atomic_amount: 200,
    };
    controller
        .apply(Transition::ConnectParent {
            record: parent_record(
                [0xa2; 32],
                [0xa1; 32],
                2,
                2,
                None,
                vec![ParentEvent {
                    cursor: Cursor {
                        parent_height: 2,
                        parent_hash: [0xa2; 32],
                        event_index: 0,
                    },
                    tag: ParentEventTag::Deposit,
                    payload: second.encode(),
                }],
                Some(CtipRecord {
                    txid: second.outpoint.txid,
                    vout: 0,
                    value_parent_atomic: 300,
                    sequence: 1,
                }),
            ),
        })
        .unwrap();

    let all = execution_plan_for_tip(&controller).unwrap();
    assert_eq!(all.batch.parent_hash, [0xa2; 32]);
    assert_eq!(all.batch.operations.len(), 2);
    let suffix = execution_plan_since(&controller, first_cursor).unwrap();
    assert_eq!(suffix.batch.operations.len(), 1);
    assert!(matches!(
        suffix.batch.operations[0],
        SystemOperation::CreditDeposit { deposit_id, .. } if deposit_id == second.id()
    ));
    let absent = Cursor {
        parent_height: 9,
        parent_hash: [9; 32],
        event_index: 0,
    };
    assert!(execution_plan_since(&controller, absent).is_err());
    fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn assembled_node_imports_repairs_unwind_notification_and_replaces_branch() {
    let key_pair = deterministic_key_pair();
    let sender = public_key_to_address(key_pair.public_key());
    let spec = chain_spec(sender);
    let execution_factory = create_test_provider_factory_with_chain_spec(spec.clone());
    save_genesis(&execution_factory, spec.clone());

    let directory = std::env::temp_dir().join(format!(
        "evmdc-assembled-tree-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    let mut controller =
        JournalStore::open(directory.join("controller.json"), "manifest-v1", 6).unwrap();
    controller
        .apply(Transition::ConnectParent { record: parent() })
        .unwrap();
    let candidate = build_candidate(&execution_factory, spec.clone(), &controller, &key_pair);
    let replacement = build_candidate_with_target(
        &execution_factory,
        spec.clone(),
        &controller,
        &key_pair,
        Address::repeat_byte(0x66),
    );
    let rehydrated = EthereumExecutedBlockRehydrator::new(&execution_factory, environment_config())
        .rehydrate(&candidate)
        .unwrap();
    let replacement_rehydrated =
        EthereumExecutedBlockRehydrator::new(&execution_factory, environment_config())
            .rehydrate(&replacement)
            .unwrap();
    let before_head = candidate.block.head.clone();
    let after_head = replacement.block.head.clone();
    let genesis_header = spec.sealed_genesis_header();
    let ancestor_head = CanonicalHead {
        hash: genesis_header.hash().0,
        number: genesis_header.number,
        state_root: genesis_header.state_root.0,
        receipts_root: genesis_header.receipts_root.0,
    };
    let marker = PreparedTreeTransitionV1::prepare(
        TreeTransitionKindV1::Replace,
        TreeTransitionHeadsV1 {
            before: before_head.clone(),
            ancestor: Some(ancestor_head),
            after: after_head.clone(),
        },
        std::slice::from_ref(&replacement),
        ControllerBinding {
            generation: 1,
            commitment: [0x91; 32],
            canonical_head: Some(before_head.hash),
        },
        ControllerBinding {
            generation: 2,
            commitment: [0x92; 32],
            canonical_head: Some(after_head.hash),
        },
        b"replace-a-with-b",
    )
    .unwrap();
    let marker_path = directory.join("tree-transition.json");
    let mut marker_store = TreeCrashMarkerStoreV1::create_new(&marker_path, marker).unwrap();

    let mut node_config = NodeConfig::new(spec.clone())
        .with_datadir_args(DatadirArgs {
            datadir: MaybePlatformPath::<DataDirPath>::from(directory.join("node-data")),
            static_files_path: Some(directory.join("node-static")),
            rocksdb_path: Some(directory.join("node-rocksdb")),
            pprof_dumps_path: Some(directory.join("node-pprof")),
        })
        .with_unused_ports();
    node_config.rpc.http = true;
    node_config.rpc.ws = true;
    node_config.rpc.ipcdisable = true;
    node_config.rpc.disable_auth_server = true;
    node_config.network.discovery.disable_discovery = true;
    node_config.network.trusted_only = true;
    node_config.network.bootnodes = Some(Vec::new());
    node_config.network.no_persist_peers = true;
    node_config.network.disable_tx_gossip = true;
    node_config
        .engine
        .always_process_payload_attributes_on_canonical_head = true;
    node_config.engine.allow_unwind_canonical_header = true;
    node_config.engine.persistence_threshold = 0;
    node_config.engine.persistence_backpressure_threshold = 1;
    node_config.engine.memory_block_buffer_target = 0;
    let database = reth_db::test_utils::create_test_rw_db_with_datadir(directory.join("reth"));
    let (ingress, payload_service) = drivechain_payload_service(8);
    let handle = NodeBuilder::new(node_config)
        .with_database(database)
        .with_launch_context(reth_tasks::Runtime::test())
        .launch_node(DrivechainNodeV1::new(payload_service))
        .await
        .unwrap();
    let mut notifications = handle.node.provider.subscribe_to_canonical_state();
    let mut persisted = handle.node.provider.subscribe_persisted_block();
    let tree = RethCanonicalTreePortV1::new(
        ingress,
        handle.node.add_ons_handle.beacon_engine_handle.clone(),
    );

    tree.insert_executed(rehydrated.executed.clone(), U256::ZERO)
        .await
        .unwrap();
    let candidate_hash = B256::from(candidate.candidate.hash);
    let imported = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if handle
                .node
                .provider
                .find_block_by_hash(candidate_hash, Default::default())
                .is_ok_and(|block| block.is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        imported.is_ok(),
        "executed block never entered Reth's block tree"
    );

    let genesis_hash = spec.genesis_hash();
    let prevalidated = PrevalidatedForkchoiceV1::new(
        alloy_rpc_types_engine::ForkchoiceState {
            head_block_hash: candidate_hash,
            safe_block_hash: genesis_hash,
            finalized_block_hash: genesis_hash,
        },
        candidate_hash,
        &[candidate_hash, genesis_hash],
    )
    .unwrap();
    tree.fork_choice_updated(prevalidated).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), notifications.recv())
        .await
        .expect("canonical notification timeout")
        .expect("canonical notification stream closed");
    assert_eq!(
        handle.node.provider.block_hash(1).unwrap(),
        Some(candidate_hash)
    );
    let block = handle
        .node
        .provider
        .block_by_hash(candidate_hash)
        .unwrap()
        .unwrap();
    assert_eq!(block.header.state_root.0, candidate.block.head.state_root);
    assert_eq!(
        block.header.receipts_root.0,
        candidate.block.head.receipts_root
    );

    let unwind_forkchoice = PrevalidatedForkchoiceV1::new(
        alloy_rpc_types_engine::ForkchoiceState {
            head_block_hash: genesis_hash,
            safe_block_hash: genesis_hash,
            finalized_block_hash: genesis_hash,
        },
        genesis_hash,
        &[genesis_hash],
    )
    .unwrap();
    let genesis_executed = ExecutedBlock::new(
        Arc::new(
            SealedBlock::<Block>::from_sealed_parts(
                spec.sealed_genesis_header(),
                Default::default(),
            )
            .try_recover()
            .unwrap(),
        ),
        Arc::new(BlockExecutionOutput::default()),
        ComputedTrieData::default(),
    );
    let expected_unwind = NewCanonicalChain::Reorg {
        new: vec![genesis_executed],
        old: vec![rehydrated.executed.clone()],
    }
    .to_chain_notification();
    let replacement_hash = B256::from(replacement.candidate.hash);
    let replacement_forkchoice = PrevalidatedForkchoiceV1::new(
        alloy_rpc_types_engine::ForkchoiceState {
            head_block_hash: replacement_hash,
            safe_block_hash: genesis_hash,
            finalized_block_hash: genesis_hash,
        },
        replacement_hash,
        &[replacement_hash, genesis_hash],
    )
    .unwrap();
    let expected_replacement = NewCanonicalChain::Commit {
        new: vec![replacement_rehydrated.executed.clone()],
    }
    .to_chain_notification();
    drive_reth_tree_transition_v1(
        &tree,
        RethTreeTransitionRequestV1 {
            notification_state: &handle.node.provider.canonical_in_memory_state(),
            notifications: &mut notifications,
            persisted: &mut persisted,
            marker: &mut marker_store,
            executed_payloads: &[(replacement_rehydrated.executed, U256::ZERO)],
            ancestor: Some(RethForkchoiceStepV1 {
                prevalidated: unwind_forkchoice,
                expected_notification: expected_unwind,
            }),
            target: Some(RethForkchoiceStepV1 {
                prevalidated: replacement_forkchoice,
                expected_notification: expected_replacement,
            }),
            notification_timeout: Duration::from_secs(10),
            verify_database: || {
                handle
                    .node
                    .provider
                    .database_provider_ro()
                    .ok()
                    .and_then(|database| database.block_by_hash(replacement_hash).ok().flatten())
                    .is_some_and(|block| {
                        block.header.state_root.0 == replacement.block.head.state_root
                            && block.header.receipts_root.0 == replacement.block.head.receipts_root
                    })
            },
        },
    )
    .await
    .unwrap();
    assert_eq!(
        marker_store.marker().phase,
        TreeCrashPhaseV1::DatabasePersisted
    );
    assert_eq!(
        handle.node.provider.block_hash(1).unwrap(),
        Some(replacement_hash)
    );
    let replacement_block = handle
        .node
        .provider
        .block_by_hash(replacement_hash)
        .unwrap()
        .unwrap();
    assert_eq!(
        replacement_block.header.state_root.0,
        replacement.block.head.state_root
    );
    assert_eq!(
        replacement_block.header.receipts_root.0,
        replacement.block.head.receipts_root
    );

    let _ = fs::remove_dir_all(directory);
}

#[tokio::test]
async fn assembled_tree_persists_then_atomically_commits_controller_and_sidecar() {
    let key_pair = deterministic_key_pair();
    let sender = public_key_to_address(key_pair.public_key());
    let spec = chain_spec(sender);
    let execution_factory = create_test_provider_factory_with_chain_spec(spec.clone());
    save_genesis(&execution_factory, spec.clone());

    let directory = std::env::temp_dir().join(format!(
        "evmdc-assembled-tree-commit-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&directory).unwrap();

    let mut node_config = NodeConfig::new(spec.clone())
        .with_datadir_args(DatadirArgs {
            datadir: MaybePlatformPath::<DataDirPath>::from(directory.join("node-data")),
            static_files_path: Some(directory.join("node-static")),
            rocksdb_path: Some(directory.join("node-rocksdb")),
            pprof_dumps_path: Some(directory.join("node-pprof")),
        })
        .with_unused_ports();
    node_config.rpc.http = true;
    node_config.rpc.ws = true;
    node_config.rpc.ipcdisable = true;
    node_config.rpc.disable_auth_server = true;
    node_config.network.discovery.disable_discovery = true;
    node_config.network.trusted_only = true;
    node_config.network.bootnodes = Some(Vec::new());
    node_config.network.no_persist_peers = true;
    node_config.network.disable_tx_gossip = true;
    node_config
        .engine
        .always_process_payload_attributes_on_canonical_head = true;
    node_config.engine.allow_unwind_canonical_header = true;
    node_config.engine.persistence_threshold = 0;
    node_config.engine.persistence_backpressure_threshold = 1;
    node_config.engine.memory_block_buffer_target = 0;
    let database = reth_db::test_utils::create_test_rw_db_with_datadir(directory.join("reth"));
    let (ingress, payload_service) = drivechain_payload_service(8);
    let handle = NodeBuilder::new(node_config)
        .with_database(database)
        .with_launch_context(reth_tasks::Runtime::test())
        .launch_node(DrivechainNodeV1::new(payload_service))
        .await
        .unwrap();
    let tree = RethCanonicalTreePortV1::new(
        ingress,
        handle.node.add_ons_handle.beacon_engine_handle.clone(),
    );
    let notifications = handle.node.provider.subscribe_to_canonical_state();
    let persisted = handle.node.provider.subscribe_persisted_block();
    let mut durable = RethDurableCanonicalView::new(&handle.node.provider);
    let paths = PersistentLiveNodePaths::new(directory.join("tree-node"));
    let (mut core, recovery) = TreeLiveNodeCore::open(&mut durable, &paths, "manifest-v1").unwrap();
    assert_eq!(recovery.canonical, None);
    assert!(recovery.candidate_registrations.is_empty());
    assert!(matches!(
        core.prepare_parent(parent(), Vec::new()).unwrap(),
        ParentTreePlanV1::NoCommitment
    ));
    let candidate = build_candidate(
        &execution_factory,
        spec.clone(),
        core.controller(),
        &key_pair,
    );
    core.prepare_candidate(candidate.clone()).unwrap();
    let replacement_candidate = build_candidate_with_target(
        &execution_factory,
        spec.clone(),
        core.controller(),
        &key_pair,
        Address::repeat_byte(0x66),
    );
    core.prepare_candidate(replacement_candidate.clone())
        .unwrap();
    let committed_parent = ParentRecord {
        hash: [0xc2; 32],
        previous_hash: PARENT_ANCHOR,
        height: 2,
        timestamp: 1_750_000_002,
        cumulative_work: [2; 32],
        bmm_commitment: Some(candidate.candidate.hash),
        events: Vec::new(),
        ctip_after: None,
        raw_enforcer_response: vec![0xc2],
    };
    let marker_path = directory.join("tree-transition.json");
    let backend = RethCanonicalTreeBackendV1::new(RethCanonicalTreeBackendConfigV1 {
        rehydrator: EthereumExecutedBlockRehydrator::new(
            &handle.node.provider,
            environment_config(),
        ),
        database: &durable,
        provider: &handle.node.provider,
        pool: &handle.node.pool,
        tree: &tree,
        notification_state: handle.node.provider.canonical_in_memory_state(),
        notifications,
        persisted,
        marker_path: marker_path.clone(),
        notification_timeout: Duration::from_secs(10),
        rpc_head: || -> Result<CanonicalHead, std::io::Error> {
            let number = handle.node.provider.last_block_number().unwrap();
            let hash = handle.node.provider.block_hash(number).unwrap().unwrap();
            let header = handle
                .node
                .provider
                .header_by_number(number)
                .unwrap()
                .unwrap();
            Ok(CanonicalHead {
                hash: hash.0,
                number,
                state_root: header.state_root.0,
                receipts_root: header.receipts_root.0,
            })
        },
        node: PhantomData::<MockNodeTypesWithDB<DatabaseEnv>>,
    });
    let mut executor = AssembledTreePlanExecutorV1::new(core, backend);
    let acceptance = executor
        .execute_records(vec![committed_parent])
        .await
        .unwrap()
        .remove(0);
    assert!(matches!(acceptance, ParentAcceptance::Canonicalized(_)));
    assert!(!marker_path.exists());
    assert_eq!(
        executor
            .core()
            .controller()
            .journal()
            .core()
            .canonical_evm_head,
        Some(candidate.candidate.hash)
    );
    assert_eq!(
        executor.core().canonical().canonical_head(),
        &candidate.block.head
    );

    let replacement_parent = ParentRecord {
        hash: [0xd2; 32],
        previous_hash: PARENT_ANCHOR,
        height: 2,
        timestamp: 1_750_000_003,
        cumulative_work: [3; 32],
        bmm_commitment: Some(replacement_candidate.candidate.hash),
        events: Vec::new(),
        ctip_after: None,
        raw_enforcer_response: vec![0xd2],
    };
    let genesis_header = spec.sealed_genesis_header();
    let genesis_head = CanonicalHead {
        hash: genesis_header.hash().0,
        number: genesis_header.number,
        state_root: genesis_header.state_root.0,
        receipts_root: genesis_header.receipts_root.0,
    };
    let disconnects = vec![([0xc2; 32], vec![0xdd])];
    let (unwind, replacement_acceptances) = executor
        .execute_replacement(disconnects, vec![replacement_parent.clone()], genesis_head)
        .await
        .unwrap();
    assert_eq!(unwind, CommitOutcome::Applied);
    assert_eq!(replacement_acceptances.len(), 1);
    assert!(matches!(
        replacement_acceptances[0],
        ParentAcceptance::Canonicalized(_)
    ));
    assert_eq!(
        executor.core().canonical().canonical_head(),
        &replacement_candidate.block.head
    );
    assert_eq!(
        executor.core().controller().journal().core().parents.last(),
        Some(&replacement_parent)
    );
    assert_eq!(
        handle.node.provider.block_hash(1).unwrap(),
        Some(B256::from(replacement_candidate.candidate.hash)),
        "Reth durable canonical block must be replaced"
    );

    let _ = fs::remove_dir_all(directory);
}

#[test]
fn metadata_v3_real_node_lifecycle_is_restart_and_reorg_exact() {
    let key_pair = generators::generate_key(&mut generators::rng());
    let sender = public_key_to_address(key_pair.public_key());
    let spec = chain_spec(sender);
    let factory = create_test_provider_factory_with_chain_spec(spec.clone());
    save_genesis(&factory, spec.clone());
    let genesis = CanonicalHead {
        hash: spec.genesis_hash().0,
        number: 0,
        state_root: spec.genesis_header().state_root.0,
        receipts_root: spec.genesis_header().receipts_root.0,
    };

    let directory = std::env::temp_dir().join(format!(
        "evmdc-metadata-v3-lifecycle-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).unwrap();
    let controller_path = directory.join("controller.json");
    let canonical_path = directory.join("canonical.json");
    let bmm_path = directory.join("bmm.json");
    let manifest = "metadata-v3-lifecycle";
    let mut controller =
        JournalStore::open(&controller_path, manifest, BMM_SIDECHAIN_SLOT).unwrap();
    let (plan, settled_id, failed_id, _) = initialize_lifecycle_controller(&mut controller, sender);

    let mut database = RethCanonicalDatabase::new(&factory);
    let (mut canonical, recovery) =
        CanonicalCoordinator::open(&canonical_path, manifest, &mut database, &mut controller)
            .unwrap();
    assert_eq!(recovery, None);
    let (mut bmm, recovered) = BmmStore::open(&bmm_path, manifest, &mut controller).unwrap();
    assert!(recovered.is_empty());

    let (candidate_a, request_a) = build_lifecycle_candidate(
        &factory,
        spec.clone(),
        &controller,
        &key_pair,
        plan.clone(),
        0x11,
        0x41,
    );
    let expected_a = EthereumExecutedBlockRehydrator::new(&factory, environment_config())
        .rehydrate(&candidate_a)
        .unwrap();
    bmm.prepare_candidate(&mut controller, candidate_a.clone())
        .unwrap();

    let (candidate_b, request_b) =
        build_lifecycle_candidate(&factory, spec, &controller, &key_pair, plan, 0x22, 0x42);
    let expected_b = EthereumExecutedBlockRehydrator::new(&factory, environment_config())
        .rehydrate(&candidate_b)
        .unwrap();
    bmm.prepare_candidate(&mut controller, candidate_b.clone())
        .unwrap();
    assert_ne!(candidate_a.candidate.hash, candidate_b.candidate.hash);
    assert_ne!(request_a, request_b);

    let parent_a = parent_record(
        COMMITTING_PARENT_A,
        PARENT_ANCHOR,
        4,
        4,
        Some(candidate_a.candidate.hash),
        Vec::new(),
        None,
    );
    let mut stager = RethCandidateStager::new(EthereumExecutedBlockRehydrator::new(
        &factory,
        environment_config(),
    ));
    assert_eq!(
        LiveNodeDriver::accept_parent(
            &mut bmm,
            &mut canonical,
            &mut database,
            &mut controller,
            &mut stager,
            parent_a.clone(),
        )
        .unwrap(),
        drivechain_reth::bmm::ParentAcceptance::Canonicalized(CommitOutcome::Applied)
    );
    assert_eq!(canonical.canonical_head(), &candidate_a.block.head);
    assert_eq!(
        canonical.canonical_sidecar(1),
        candidate_a.block.sidecar.as_ref()
    );
    let supply_a = controller.journal().supply();
    let pending_a = controller.journal().pending_withdrawal_entries().unwrap();
    assert_eq!(pending_a.len(), 2);
    assert!(pending_a.iter().any(|entry| entry.request_id == failed_id));
    assert!(pending_a.iter().any(|entry| entry.request_id == request_a));
    let provider = factory.latest().unwrap();
    let mut state = StateProviderDatabase::new(provider.as_ref());
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(settled_id),
            )
            .unwrap(),
        U256::ZERO
    );
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(request_a),
            )
            .unwrap(),
        U256::from(PORTAL_REQUEST_WEI)
    );
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(failed_id),
            )
            .unwrap(),
        U256::from(FAILED_REQUEST_WEI)
    );
    let sender_balance_a = state.basic(sender).unwrap().unwrap().balance;
    drop(provider);

    drop(database);
    drop(canonical);
    drop(bmm);
    drop(controller);
    let mut controller =
        JournalStore::open(&controller_path, manifest, BMM_SIDECHAIN_SLOT).unwrap();
    let mut database = RethCanonicalDatabase::new(&factory);
    let (mut canonical, recovery) =
        CanonicalCoordinator::open(&canonical_path, manifest, &mut database, &mut controller)
            .unwrap();
    assert_eq!(recovery, None);
    let (mut bmm, recovered) = BmmStore::open(&bmm_path, manifest, &mut controller).unwrap();
    assert!(recovered.is_empty());
    let restarted_a = EthereumExecutedBlockRehydrator::new(&factory, environment_config())
        .rehydrate(bmm.candidate(candidate_a.candidate.hash).unwrap())
        .unwrap();
    assert_eq!(restarted_a.executed, expected_a.executed);
    assert_eq!(restarted_a.portal_requests, expected_a.portal_requests);
    assert!(matches!(
        EthereumExecutedBlockRehydrator::new(&factory, environment_config())
            .rehydrate(bmm.candidate(candidate_b.candidate.hash).unwrap()),
        Err(RethRehydrationError::NoncanonicalParent)
    ));

    let parent_b = parent_record(
        COMMITTING_PARENT_B,
        PARENT_ANCHOR,
        4,
        5,
        Some(candidate_b.candidate.hash),
        Vec::new(),
        None,
    );
    let before_failed_unwind = controller.generation();
    assert!(
        bmm.replace_parent_branch(
            &mut canonical,
            &mut database,
            &mut controller,
            &[([0xff; 32], vec![0xdd])],
            std::slice::from_ref(&parent_b),
            genesis.clone(),
        )
        .is_err()
    );
    assert_eq!(controller.generation(), before_failed_unwind);
    assert_eq!(canonical.canonical_head(), &candidate_a.block.head);

    assert_eq!(
        bmm.replace_parent_branch(
            &mut canonical,
            &mut database,
            &mut controller,
            &[(COMMITTING_PARENT_A, vec![0xdd])],
            std::slice::from_ref(&parent_b),
            genesis.clone(),
        )
        .unwrap(),
        CommitOutcome::Applied
    );
    assert_eq!(canonical.canonical_head(), &genesis);
    let provider = factory.latest().unwrap();
    let mut state = StateProviderDatabase::new(provider.as_ref());
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(settled_id),
            )
            .unwrap(),
        U256::from(PORTAL_REQUEST_WEI)
    );
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(request_a),
            )
            .unwrap(),
        U256::ZERO
    );
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(failed_id),
            )
            .unwrap(),
        U256::from(FAILED_REQUEST_WEI)
    );
    drop(provider);

    let mut stager = RethCandidateStager::new(EthereumExecutedBlockRehydrator::new(
        &factory,
        environment_config(),
    ));
    assert_eq!(
        LiveNodeDriver::accept_parent(
            &mut bmm,
            &mut canonical,
            &mut database,
            &mut controller,
            &mut stager,
            parent_b,
        )
        .unwrap(),
        drivechain_reth::bmm::ParentAcceptance::Canonicalized(CommitOutcome::Applied)
    );
    assert_eq!(canonical.canonical_head(), &candidate_b.block.head);
    assert_eq!(
        canonical.canonical_sidecar(1),
        candidate_b.block.sidecar.as_ref()
    );
    let restarted_b = EthereumExecutedBlockRehydrator::new(&factory, environment_config())
        .rehydrate(bmm.candidate(candidate_b.candidate.hash).unwrap())
        .unwrap();
    assert_eq!(restarted_b.executed, expected_b.executed);
    assert_eq!(restarted_b.portal_requests, expected_b.portal_requests);
    assert_eq!(controller.journal().supply(), supply_a);
    let pending_b = controller.journal().pending_withdrawal_entries().unwrap();
    assert_eq!(pending_b.len(), 2);
    assert!(pending_b.iter().any(|entry| entry.request_id == failed_id));
    assert!(pending_b.iter().any(|entry| entry.request_id == request_b));
    assert_eq!(
        pending_withdrawals_root(&pending_b).unwrap(),
        candidate_b.candidate.sidecar.withdrawal_root
    );

    let provider = factory.latest().unwrap();
    let mut state = StateProviderDatabase::new(provider.as_ref());
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(settled_id),
            )
            .unwrap(),
        U256::ZERO
    );
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(request_a),
            )
            .unwrap(),
        U256::ZERO
    );
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(request_b),
            )
            .unwrap(),
        U256::from(PORTAL_REQUEST_WEI)
    );
    assert_eq!(
        state
            .storage(
                Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                pending_storage_key(failed_id),
            )
            .unwrap(),
        U256::from(FAILED_REQUEST_WEI)
    );
    assert_eq!(
        state.basic(sender).unwrap().unwrap().balance,
        sender_balance_a
    );
    drop(provider);
    assert_eq!(
        factory.block_hash(1).unwrap().unwrap().0,
        candidate_b.candidate.hash
    );
    let header = factory.header_by_number(1).unwrap().unwrap();
    assert_eq!(header.parent_hash.0, candidate_b.block.parent_hash);
    assert_eq!(header.state_root.0, candidate_b.block.head.state_root);
    assert_eq!(header.receipts_root.0, candidate_b.block.head.receipts_root);
    assert_eq!(
        header.extra_data.as_ref(),
        candidate_b.candidate.sidecar.drivechain_root
    );

    drop(database);
    drop(canonical);
    drop(bmm);
    drop(controller);
    fs::remove_dir_all(directory).unwrap();
}

#[derive(Clone)]
struct LoopbackBlock {
    anchor: ParentAnchor,
    info_commitment: Option<Hash32>,
    lookup_commitment: Option<Hash32>,
    events: Vec<main::block_info::Event>,
}

struct LoopbackEnforcerState {
    blocks: Vec<LoopbackBlock>,
    network: main::Network,
    proposal_description: Vec<u8>,
    activation_height: u32,
    ctip: Option<main::get_ctip_response::Ctip>,
    stream_events: Vec<main::SubscribeEventsResponse>,
    fail_range: bool,
    malformed_range: bool,
    fail_bid: bool,
    bid_txid: Hash32,
    submitted_bids: Vec<main::CreateBmmCriticalDataTransactionRequest>,
    broadcast_bundles: Vec<Vec<u8>>,
}

#[derive(Clone)]
struct LoopbackEnforcer {
    state: Arc<Mutex<LoopbackEnforcerState>>,
}

#[derive(Clone)]
struct LoopbackParentView {
    state: Arc<Mutex<LoopbackEnforcerState>>,
    genesis: Hash32,
}

#[derive(Clone)]
struct MismatchingParentView {
    inner: LoopbackParentView,
    mismatch_height: u32,
}

impl ParentChainView for LoopbackParentView {
    fn genesis_hash(&self) -> Result<Hash32, AdapterError> {
        Ok(self.genesis)
    }

    fn canonical_anchor(&self, height: u32) -> Result<ParentAnchor, AdapterError> {
        self.state
            .lock()
            .unwrap()
            .blocks
            .iter()
            .find(|block| block.anchor.height == height)
            .map(|block| block.anchor)
            .ok_or(AdapterError::Unavailable)
    }
}

impl ParentChainView for MismatchingParentView {
    fn genesis_hash(&self) -> Result<Hash32, AdapterError> {
        self.inner.genesis_hash()
    }

    fn canonical_anchor(&self, height: u32) -> Result<ParentAnchor, AdapterError> {
        let mut anchor = self.inner.canonical_anchor(height)?;
        if height == self.mismatch_height {
            anchor.timestamp = anchor.timestamp.saturating_add(1);
        }
        Ok(anchor)
    }
}

type LoopbackStream<T> =
    Pin<Box<dyn tonic::codegen::tokio_stream::Stream<Item = Result<T, tonic::Status>> + Send>>;

#[tonic::async_trait]
impl main::validator_service_server::ValidatorService for LoopbackEnforcer {
    async fn get_block_header_info(
        &self,
        _: tonic::Request<main::GetBlockHeaderInfoRequest>,
    ) -> Result<tonic::Response<main::GetBlockHeaderInfoResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("get_block_header_info"))
    }

    async fn get_block_info(
        &self,
        request: tonic::Request<main::GetBlockInfoRequest>,
    ) -> Result<tonic::Response<main::GetBlockInfoResponse>, tonic::Status> {
        let request = request.into_inner();
        if request.sidechain_id != Some(u32::from(BMM_SIDECHAIN_SLOT)) {
            return Err(tonic::Status::invalid_argument("wrong sidechain"));
        }
        let hash = proto_hash(
            request
                .block_hash
                .as_ref()
                .and_then(|value| value.hex.as_deref()),
        )?;
        let state = self.state.lock().unwrap();
        if state.fail_range {
            return Err(tonic::Status::unavailable("injected range interruption"));
        }
        let index = state
            .blocks
            .iter()
            .position(|block| block.anchor.hash == hash)
            .ok_or_else(|| tonic::Status::not_found("block"))?;
        let max_ancestors = request.max_ancestors.unwrap_or(0) as usize;
        let first = index.saturating_sub(max_ancestors);
        let mut infos = state.blocks[first..=index]
            .iter()
            .rev()
            .map(|block| main::get_block_info_response::Info {
                header_info: Some(proto_header(block.anchor)),
                block_info: Some(proto_block_info(block)),
            })
            .collect::<Vec<_>>();
        if state.malformed_range {
            infos[0].block_info = None;
        }
        Ok(tonic::Response::new(main::GetBlockInfoResponse { infos }))
    }

    async fn get_bmm_h_star_commitment(
        &self,
        request: tonic::Request<main::GetBmmHStarCommitmentRequest>,
    ) -> Result<tonic::Response<main::GetBmmHStarCommitmentResponse>, tonic::Status> {
        let request = request.into_inner();
        let hash = proto_hash(
            request
                .block_hash
                .as_ref()
                .and_then(|value| value.hex.as_deref()),
        )?;
        let state = self.state.lock().unwrap();
        let block = state
            .blocks
            .iter()
            .find(|block| block.anchor.hash == hash)
            .ok_or_else(|| tonic::Status::not_found("block"))?;
        Ok(tonic::Response::new(main::GetBmmHStarCommitmentResponse {
            result: Some(
                main::get_bmm_h_star_commitment_response::Result::Commitment(
                    main::get_bmm_h_star_commitment_response::Commitment {
                        commitment: block.lookup_commitment.map(proto_consensus_hash),
                        ancestor_commitments: Vec::new(),
                    },
                ),
            ),
        }))
    }

    async fn get_chain_info(
        &self,
        _: tonic::Request<main::GetChainInfoRequest>,
    ) -> Result<tonic::Response<main::GetChainInfoResponse>, tonic::Status> {
        let state = self.state.lock().unwrap();
        Ok(tonic::Response::new(main::GetChainInfoResponse {
            network: state.network as i32,
            bip300_constants: None,
        }))
    }

    async fn get_chain_tip(
        &self,
        _: tonic::Request<main::GetChainTipRequest>,
    ) -> Result<tonic::Response<main::GetChainTipResponse>, tonic::Status> {
        let state = self.state.lock().unwrap();
        let tip = state
            .blocks
            .last()
            .ok_or_else(|| tonic::Status::unavailable("empty chain"))?;
        Ok(tonic::Response::new(main::GetChainTipResponse {
            block_header_info: Some(proto_header(tip.anchor)),
        }))
    }

    async fn get_ctip(
        &self,
        _: tonic::Request<main::GetCtipRequest>,
    ) -> Result<tonic::Response<main::GetCtipResponse>, tonic::Status> {
        Ok(tonic::Response::new(main::GetCtipResponse {
            ctip: self.state.lock().unwrap().ctip.clone(),
        }))
    }

    async fn get_sidechains(
        &self,
        _: tonic::Request<main::GetSidechainsRequest>,
    ) -> Result<tonic::Response<main::GetSidechainsResponse>, tonic::Status> {
        let state = self.state.lock().unwrap();
        let mut encoded = Vec::with_capacity(state.proposal_description.len() + 1);
        encoded.push(
            u8::try_from(state.proposal_description.len())
                .map_err(|_| tonic::Status::internal("description"))?,
        );
        encoded.extend_from_slice(&state.proposal_description);
        Ok(tonic::Response::new(main::GetSidechainsResponse {
            sidechains: vec![main::get_sidechains_response::SidechainInfo {
                sidechain_number: Some(u32::from(BMM_SIDECHAIN_SLOT)),
                description: Some(common::ConsensusHex {
                    hex: Some(hex::encode(encoded)),
                }),
                vote_count: Some(0),
                proposal_height: Some(0),
                activation_height: Some(state.activation_height),
                declaration: None,
            }],
        }))
    }

    async fn get_coinbase_psbt(
        &self,
        _: tonic::Request<main::GetCoinbasePsbtRequest>,
    ) -> Result<tonic::Response<main::GetCoinbasePsbtResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("get_coinbase_psbt"))
    }

    async fn get_sidechain_proposals(
        &self,
        _: tonic::Request<main::GetSidechainProposalsRequest>,
    ) -> Result<tonic::Response<main::GetSidechainProposalsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("get_sidechain_proposals"))
    }

    async fn get_two_way_peg_data(
        &self,
        _: tonic::Request<main::GetTwoWayPegDataRequest>,
    ) -> Result<tonic::Response<main::GetTwoWayPegDataResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("get_two_way_peg_data"))
    }

    type SubscribeEventsStream = LoopbackStream<main::SubscribeEventsResponse>;

    async fn subscribe_events(
        &self,
        request: tonic::Request<main::SubscribeEventsRequest>,
    ) -> Result<tonic::Response<Self::SubscribeEventsStream>, tonic::Status> {
        if request.into_inner().sidechain_id != Some(u32::from(BMM_SIDECHAIN_SLOT)) {
            return Err(tonic::Status::invalid_argument("wrong sidechain"));
        }
        let events = self
            .state
            .lock()
            .unwrap()
            .stream_events
            .clone()
            .into_iter()
            .map(Ok);
        Ok(tonic::Response::new(Box::pin(
            tonic::codegen::tokio_stream::iter(events).chain(
                tonic::codegen::tokio_stream::pending::<
                    Result<main::SubscribeEventsResponse, tonic::Status>,
                >(),
            ),
        )))
    }

    type SubscribeHeaderSyncProgressStream =
        LoopbackStream<main::SubscribeHeaderSyncProgressResponse>;

    async fn subscribe_header_sync_progress(
        &self,
        _: tonic::Request<main::SubscribeHeaderSyncProgressRequest>,
    ) -> Result<tonic::Response<Self::SubscribeHeaderSyncProgressStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("header sync progress"))
    }

    async fn stop(
        &self,
        _: tonic::Request<main::StopRequest>,
    ) -> Result<tonic::Response<main::StopResponse>, tonic::Status> {
        Err(tonic::Status::permission_denied("fixture cannot stop"))
    }
}

#[tonic::async_trait]
impl main::wallet_service_server::WalletService for LoopbackEnforcer {
    async fn broadcast_withdrawal_bundle(
        &self,
        request: tonic::Request<main::BroadcastWithdrawalBundleRequest>,
    ) -> Result<tonic::Response<main::BroadcastWithdrawalBundleResponse>, tonic::Status> {
        let request = request.into_inner();
        if request.sidechain_id != Some(u32::from(BMM_SIDECHAIN_SLOT)) {
            return Err(tonic::Status::invalid_argument("wrong sidechain"));
        }
        let transaction = request
            .transaction
            .filter(|transaction| !transaction.is_empty())
            .ok_or_else(|| tonic::Status::invalid_argument("empty transaction"))?;
        self.state
            .lock()
            .unwrap()
            .broadcast_bundles
            .push(transaction);
        Ok(tonic::Response::new(
            main::BroadcastWithdrawalBundleResponse {},
        ))
    }

    async fn create_bmm_critical_data_transaction(
        &self,
        request: tonic::Request<main::CreateBmmCriticalDataTransactionRequest>,
    ) -> Result<tonic::Response<main::CreateBmmCriticalDataTransactionResponse>, tonic::Status>
    {
        let request = request.into_inner();
        if request.sidechain_id != Some(u32::from(BMM_SIDECHAIN_SLOT))
            || request.critical_hash.is_none()
            || request.prev_bytes.is_none()
        {
            return Err(tonic::Status::invalid_argument("invalid bid"));
        }
        let mut state = self.state.lock().unwrap();
        if state.fail_bid {
            return Err(tonic::Status::unavailable("ambiguous bid transport"));
        }
        state.submitted_bids.push(request);
        Ok(tonic::Response::new(
            main::CreateBmmCriticalDataTransactionResponse {
                txid: Some(proto_reverse_hash(state.bid_txid)),
            },
        ))
    }

    async fn create_deposit_transaction(
        &self,
        _: tonic::Request<main::CreateDepositTransactionRequest>,
    ) -> Result<tonic::Response<main::CreateDepositTransactionResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("create_deposit_transaction"))
    }

    async fn create_new_address(
        &self,
        _: tonic::Request<main::CreateNewAddressRequest>,
    ) -> Result<tonic::Response<main::CreateNewAddressResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("create_new_address"))
    }

    type CreateSidechainProposalStream = LoopbackStream<main::CreateSidechainProposalResponse>;

    async fn create_sidechain_proposal(
        &self,
        _: tonic::Request<main::CreateSidechainProposalRequest>,
    ) -> Result<tonic::Response<Self::CreateSidechainProposalStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("proposal"))
    }

    async fn submit_sidechain_proposal(
        &self,
        _: tonic::Request<main::SubmitSidechainProposalRequest>,
    ) -> Result<tonic::Response<main::SubmitSidechainProposalResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("submit_sidechain_proposal"))
    }

    async fn create_wallet(
        &self,
        _: tonic::Request<main::CreateWalletRequest>,
    ) -> Result<tonic::Response<main::CreateWalletResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("create_wallet"))
    }

    async fn get_balance(
        &self,
        _: tonic::Request<main::GetBalanceRequest>,
    ) -> Result<tonic::Response<main::GetBalanceResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("get_balance"))
    }

    async fn list_sidechain_deposit_transactions(
        &self,
        _: tonic::Request<main::ListSidechainDepositTransactionsRequest>,
    ) -> Result<tonic::Response<main::ListSidechainDepositTransactionsResponse>, tonic::Status>
    {
        Err(tonic::Status::unimplemented(
            "list_sidechain_deposit_transactions",
        ))
    }

    async fn list_transactions(
        &self,
        _: tonic::Request<main::ListTransactionsRequest>,
    ) -> Result<tonic::Response<main::ListTransactionsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("list_transactions"))
    }

    async fn list_unspent_outputs(
        &self,
        _: tonic::Request<main::ListUnspentOutputsRequest>,
    ) -> Result<tonic::Response<main::ListUnspentOutputsResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("list_unspent_outputs"))
    }

    async fn get_info(
        &self,
        _: tonic::Request<main::GetInfoRequest>,
    ) -> Result<tonic::Response<main::GetInfoResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("get_info"))
    }

    async fn send_transaction(
        &self,
        _: tonic::Request<main::SendTransactionRequest>,
    ) -> Result<tonic::Response<main::SendTransactionResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("send_transaction"))
    }

    async fn unlock_wallet(
        &self,
        _: tonic::Request<main::UnlockWalletRequest>,
    ) -> Result<tonic::Response<main::UnlockWalletResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("unlock_wallet"))
    }

    type GenerateBlocksStream = LoopbackStream<main::GenerateBlocksResponse>;

    async fn generate_blocks(
        &self,
        _: tonic::Request<main::GenerateBlocksRequest>,
    ) -> Result<tonic::Response<Self::GenerateBlocksStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("generate"))
    }
}

fn proto_reverse_hash(hash: Hash32) -> common::ReverseHex {
    common::ReverseHex {
        hex: Some(hex::encode(hash)),
    }
}

fn proto_consensus_hash(hash: Hash32) -> common::ConsensusHex {
    common::ConsensusHex {
        hex: Some(hex::encode(hash)),
    }
}

fn proto_hash(value: Option<&str>) -> Result<Hash32, tonic::Status> {
    hex::decode(value.ok_or_else(|| tonic::Status::invalid_argument("hash"))?)
        .map_err(|_| tonic::Status::invalid_argument("hash"))?
        .try_into()
        .map_err(|_| tonic::Status::invalid_argument("hash"))
}

fn proto_header(anchor: ParentAnchor) -> main::BlockHeaderInfo {
    main::BlockHeaderInfo {
        block_hash: Some(proto_reverse_hash(anchor.hash)),
        prev_block_hash: Some(proto_reverse_hash(anchor.previous_hash)),
        height: anchor.height,
        // Deliberately per-block-like. Production transport replaces this with
        // independently authenticated parent RPC cumulative chainwork.
        work: Some(proto_consensus_hash([1; 32])),
        timestamp: anchor.timestamp,
    }
}

fn proto_block_info(block: &LoopbackBlock) -> main::BlockInfo {
    main::BlockInfo {
        bmm_commitment: block.info_commitment.map(proto_consensus_hash),
        events: block.events.clone(),
    }
}

fn loopback_block(
    hash: Hash32,
    previous_hash: Hash32,
    height: u32,
    cumulative_work: u8,
    commitment: Option<Hash32>,
) -> LoopbackBlock {
    let mut work = [0_u8; 32];
    work[0] = cumulative_work;
    LoopbackBlock {
        anchor: ParentAnchor {
            hash,
            previous_hash,
            height,
            timestamp: 1_750_000_000 + u64::from(height),
            cumulative_work: work,
        },
        info_commitment: commitment,
        lookup_commitment: commitment,
        events: Vec::new(),
    }
}

fn proposal_hash(description: &[u8]) -> Hash32 {
    let first = Sha256::digest(description);
    let mut displayed: Hash32 = Sha256::digest(first).into();
    displayed.reverse();
    displayed
}

fn connect_event(block: &LoopbackBlock) -> main::SubscribeEventsResponse {
    main::SubscribeEventsResponse {
        event: Some(main::subscribe_events_response::Event {
            event: Some(main::subscribe_events_response::event::Event::ConnectBlock(
                main::subscribe_events_response::event::ConnectBlock {
                    header_info: Some(proto_header(block.anchor)),
                    block_info: Some(proto_block_info(block)),
                },
            )),
        }),
    }
}

fn disconnect_event(hash: Hash32) -> main::SubscribeEventsResponse {
    main::SubscribeEventsResponse {
        event: Some(main::subscribe_events_response::Event {
            event: Some(
                main::subscribe_events_response::event::Event::DisconnectBlock(
                    main::subscribe_events_response::event::DisconnectBlock {
                        block_hash: Some(proto_reverse_hash(hash)),
                    },
                ),
            ),
        }),
    }
}

async fn spawn_loopback_enforcer(
    state: Arc<Mutex<LoopbackEnforcerState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let service = LoopbackEnforcer { state };
    let handle = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(main::validator_service_server::ValidatorServiceServer::new(
                service.clone(),
            ))
            .add_service(main::wallet_service_server::WalletServiceServer::new(
                service,
            ))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });
    (format!("http://{address}"), handle)
}

async fn spawn_loopback_parent_rpc(
    state: Arc<Mutex<LoopbackEnforcerState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let state = state.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let body_start = loop {
                    let mut chunk = [0_u8; 4096];
                    let read = socket.read(&mut chunk).await.unwrap();
                    assert_ne!(read, 0);
                    request.extend_from_slice(&chunk[..read]);
                    if let Some(split) = request.windows(4).position(|part| part == b"\r\n\r\n") {
                        break split + 4;
                    }
                };
                let headers = std::str::from_utf8(&request[..body_start]).unwrap();
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                while request.len() < body_start + content_length {
                    let mut chunk = [0_u8; 4096];
                    let read = socket.read(&mut chunk).await.unwrap();
                    assert_ne!(read, 0);
                    request.extend_from_slice(&chunk[..read]);
                }
                let call: serde_json::Value =
                    serde_json::from_slice(&request[body_start..body_start + content_length])
                        .unwrap();
                let blocks = state.lock().unwrap().blocks.clone();
                let result = match call["method"].as_str().unwrap() {
                    "getblockhash" => {
                        let height = call["params"][0].as_u64().unwrap() as u32;
                        serde_json::Value::String(display_hash(
                            blocks
                                .iter()
                                .find(|block| block.anchor.height == height)
                                .unwrap()
                                .anchor
                                .hash,
                        ))
                    }
                    "getblockheader" => {
                        let requested = call["params"][0].as_str().unwrap();
                        let block = blocks
                            .iter()
                            .find(|block| display_hash(block.anchor.hash) == requested)
                            .unwrap();
                        let mut result = serde_json::json!({
                            "hash": requested,
                            "height": block.anchor.height,
                            "time": block.anchor.timestamp,
                            "chainwork": display_work(block.anchor.cumulative_work),
                        });
                        if block.anchor.height != 0 {
                            result["previousblockhash"] =
                                serde_json::Value::String(display_hash(block.anchor.previous_hash));
                        }
                        result
                    }
                    method => panic!("unexpected parent RPC method {method}"),
                };
                let body = serde_json::to_vec(&serde_json::json!({
                    "result": result,
                    "error": null,
                    "id": call["id"],
                }))
                .unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.write_all(&body).await.unwrap();
            });
        }
    });
    (format!("http://{address}"), handle)
}

fn available_loopback_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(all(unix, feature = "process-harness"))]
fn spawn_packaged_daemon(config_path: &Path) -> std::process::Child {
    spawn_packaged_daemon_binary(Path::new(env!("CARGO_BIN_EXE_evmdc-node")), config_path)
}

#[cfg(all(unix, feature = "process-harness"))]
fn spawn_packaged_daemon_binary(binary: &Path, config_path: &Path) -> std::process::Child {
    Command::new(binary)
        .arg(config_path)
        .env("EVMD_PARENT_RPC_USER", "user")
        .env("EVMD_PARENT_RPC_PASSWORD", "password")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap()
}

#[cfg(all(unix, feature = "process-harness"))]
fn stop_packaged_daemon(child: &mut std::process::Child) {
    let status = Command::new("/bin/kill")
        .arg("-INT")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(child.wait().unwrap().success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packaged_private_verifier_launches_reconciles_and_stops_cleanly() {
    let external_compat_ready = std::env::var_os("EVMDC_EXTERNAL_COMPAT_READY").map(PathBuf::from);
    let directory = std::env::temp_dir().join(format!(
        "evmdc-packaged-verifier-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&directory).unwrap();
    let genesis = loopback_block(LOCAL_DEV_PARENT_GENESIS, [0; 32], 0, 1, None);
    let mut anchor = loopback_block([0x91; 32], LOCAL_DEV_PARENT_GENESIS, 1, 2, None);
    anchor.events.push(main::block_info::Event {
        event: Some(main::block_info::event::Event::Deposit(main::Deposit {
            sequence_number: Some(0),
            outpoint: Some(main::OutPoint {
                txid: Some(proto_reverse_hash([0xd1; 32])),
                vout: Some(0),
            }),
            output: Some(main::deposit::Output {
                address: Some(common::Hex {
                    hex: Some("f39fd6e51aad88f6f4ce6ab8827279cfffb92266".into()),
                }),
                value_sats: Some(
                    u64::try_from(PORTAL_REQUEST_WEI / u128::from(WEI_PER_PARENT_ATOMIC_UNIT))
                        .unwrap(),
                ),
            }),
        })),
    });
    let replacement = loopback_block([0x92; 32], LOCAL_DEV_PARENT_GENESIS, 1, 4, None);
    let description = hex::decode("0010657468736964652d65766d64632d763145564d204472697665636861696e207375706572736564696e67204c6179657254776f2d4c61627320657468657265756d2d73696465636861696e3b20526574682d62617365643b204249503330302f3330313b20636861696e20494420313333373b20736c6f7420363b206e6f2070726f64756374696f6e2076616c756520756e74696c2067617465732070617373396ecce7178588f54c4c63b1989b8e4693707d3b7c9d07c5edce93f3fbddd0568dff8c911f3323ae7c6e026120f29bea03f7f6b3").unwrap();
    assert_eq!(proposal_hash(&description), LOCAL_DEV_PROPOSAL);
    let state = Arc::new(Mutex::new(LoopbackEnforcerState {
        blocks: vec![genesis.clone(), anchor.clone()],
        network: main::Network::Signet,
        proposal_description: description,
        activation_height: 1,
        ctip: Some(main::get_ctip_response::Ctip {
            txid: Some(proto_reverse_hash([0xd1; 32])),
            vout: 0,
            value: u64::try_from(PORTAL_REQUEST_WEI / u128::from(WEI_PER_PARENT_ATOMIC_UNIT))
                .unwrap(),
            sequence_number: 0,
        }),
        stream_events: Vec::new(),
        fail_range: false,
        malformed_range: false,
        fail_bid: false,
        bid_txid: [0x77; 32],
        submitted_bids: Vec::new(),
        broadcast_bundles: Vec::new(),
    }));
    let (enforcer_endpoint, enforcer) = spawn_loopback_enforcer(state.clone()).await;
    let (parent_rpc_endpoint, parent_rpc) = spawn_loopback_parent_rpc(state.clone()).await;
    let expected = ExpectedIdentity {
        parent_genesis: LOCAL_DEV_PARENT_GENESIS,
        slot: BMM_SIDECHAIN_SLOT,
        proposal_hash: LOCAL_DEV_PROPOSAL,
    };
    let mut identity_probe = GrpcEnforcerAdapter::connect(&enforcer_endpoint, expected)
        .await
        .unwrap();
    let identity = identity_probe.identity().await.unwrap();
    assert_eq!(identity.network, "NETWORK_SIGNET");
    assert_eq!(identity.activation_height, 1);
    let parent_address: SocketAddr = parent_rpc_endpoint
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .unwrap();
    let parent_probe = BitcoinParentRpc::new(HttpJsonRpc::new(
        parent_address,
        "user",
        "password",
        Duration::from_secs(10),
    ));
    assert_eq!(
        parent_probe.canonical_anchor(0).unwrap().hash,
        LOCAL_DEV_PARENT_GENESIS
    );
    let genesis_path = directory.join("genesis.json");
    fs::write(
        &genesis_path,
        include_bytes!("../../../manifests/reth-v0.1-testnet-genesis.json"),
    )
    .unwrap();
    let config = AssembledNodeConfigV1 {
        version: ASSEMBLED_NODE_CONFIG_VERSION,
        mode: DaemonModeV1::IsolatedValidation,
        production_authorized: false,
        chain_id: EVM_CHAIN_ID,
        sidechain_slot: BMM_SIDECHAIN_SLOT,
        protocol_version: BMM_PROTOCOL_VERSION,
        metadata_version: drivechain_reth::bmm::BMM_METADATA_VERSION,
        execution_witness_version: drivechain_reth::bmm::BMM_EXECUTION_WITNESS_VERSION,
        parent_interface_version: PARENT_ENFORCER_INTERFACE_VERSION,
        safe_parent_depth: drivechain_reth::bmm::BMM_SAFE_PARENT_DEPTH,
        finalized_parent_depth: drivechain_reth::bmm::BMM_FINALIZED_PARENT_DEPTH,
        parent_network: "local-dev".into(),
        enforcer_network: "NETWORK_SIGNET".into(),
        parent_genesis: LOCAL_DEV_PARENT_GENESIS,
        sidechain_proposal: LOCAL_DEV_PROPOSAL,
        activation_height: 1,
        bootstrap_height: 0,
        bootstrap_hash: LOCAL_DEV_PARENT_GENESIS,
        max_parent_history: 16,
        genesis_path,
        parent_rpc_endpoint,
        enforcer_endpoint,
        candidate_rpc_endpoints: Vec::new(),
        volumes: DaemonVolumesV1 {
            root: directory.clone(),
            reth_data: directory.join("reth"),
            controller: directory.join("controller.json"),
            canonical: directory.join("canonical.json"),
            bmm: directory.join("bmm.json"),
        },
        rpc: if external_compat_ready.is_some() {
            DaemonRpcV1 {
                http: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18545),
                ws: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18546),
            }
        } else {
            DaemonRpcV1 {
                http: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), available_loopback_port()),
                ws: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), available_loopback_port()),
            }
        },
        // Port zero is intentional in the isolated process harness: the OS
        // reserves a live endpoint atomically, avoiding the check-then-bind
        // race inherent in probing a free fixed port.
        metrics: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        required_parent_capabilities: RequiredParentCapabilitiesV1 {
            historical_ranges: true,
            connect_disconnect_stream: true,
            ctip: true,
            bmm_lookup: true,
            bmm_submission: true,
            bundle_broadcast: true,
            bundle_details: false,
            bid_status_lookup: false,
        },
        private_producer: Some(PrivateProducerConfigV1 {
            beneficiary: [0x44; 20],
            bid_parent_atomic: 7,
            maximum_transactions: 128,
        }),
    };
    let secret = secp256k1::SecretKey::from_byte_array(&alloy_primitives::hex!(
        "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    ))
    .unwrap();
    let key_pair = secp256k1::Keypair::from_secret_key(&secp256k1::Secp256k1::new(), &secret);
    assert_eq!(
        public_key_to_address(key_pair.public_key()),
        Address::from_slice(&alloy_primitives::hex!(
            "f39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        ))
    );
    let portal_transaction = sign_tx_with_key_pair(
        key_pair,
        Transaction::Legacy(TxLegacy {
            chain_id: Some(EVM_CHAIN_ID),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 500_000,
            to: TxKind::Call(Address::from(WITHDRAWAL_PORTAL_ADDRESS)),
            value: U256::from(PORTAL_REQUEST_WEI),
            input: request_calldata(&p2wpkh(0x52)),
        }),
    );
    let portal_transaction_hash = format!("0x{}", hex::encode(portal_transaction.tx_hash().0));
    let raw_portal_transaction = format!("0x{}", hex::encode(portal_transaction.encoded_2718()));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let first_config = config.clone();
    let daemon = tokio::spawn(async move {
        run_private_verifying_daemon_v1(
            first_config,
            ParentRpcCredentialsV1 {
                username: "user".into(),
                password: "password".into(),
            },
            shutdown_rx,
        )
        .await
    });
    let rpc = HttpClientBuilder::default()
        .build(format!("http://{}", config.rpc.http))
        .unwrap();
    let mut ws = None;
    for _ in 0..100 {
        if let Ok(client) = WsClientBuilder::default()
            .build(format!("ws://{}", config.rpc.ws))
            .await
        {
            ws = Some(client);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let ws = ws.expect("packaged WebSocket RPC did not become available");
    let mut pending_transactions = ws
        .subscribe::<String, _>(
            "eth_subscribe",
            rpc_params!["newPendingTransactions"],
            "eth_unsubscribe",
        )
        .await
        .unwrap();
    let mut submitted = false;
    for _ in 0..100 {
        if rpc
            .request::<String, _>(
                "eth_sendRawTransaction",
                rpc_params![raw_portal_transaction.clone()],
            )
            .await
            .is_ok()
        {
            submitted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        submitted,
        "portal transaction did not enter the packaged txpool"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), pending_transactions.next())
            .await
            .expect("WebSocket pending-transaction notification timed out")
            .expect("WebSocket pending-transaction subscription closed")
            .unwrap(),
        portal_transaction_hash
    );
    pending_transactions.unsubscribe().await.unwrap();
    for _ in 0..200 {
        if state.lock().unwrap().submitted_bids.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(state.lock().unwrap().submitted_bids.len(), 1);
    let exposed_candidate_hash = proto_hash(
        state.lock().unwrap().submitted_bids[0]
            .critical_hash
            .as_ref()
            .and_then(|value| value.hex.as_deref()),
    )
    .unwrap();
    let exposed: drivechain_rpc::CandidatePackageStatus = rpc
        .request(
            "drivechain_getCandidate",
            rpc_params![format!("0x{}", hex::encode(exposed_candidate_hash))],
        )
        .await
        .unwrap();
    assert_eq!(exposed.candidate_hash, exposed_candidate_hash);
    assert_eq!(
        exposed.package_sha256,
        Hash32::from(Sha256::digest(exposed.package_json.as_bytes()))
    );
    let exposed_package =
        validate_candidate_package_response(exposed_candidate_hash, exposed.clone()).unwrap();
    assert_eq!(exposed_package.candidate.hash, exposed_candidate_hash);
    let mut tampered = exposed.clone();
    tampered.package_json.push(' ');
    assert!(validate_candidate_package_response(exposed_candidate_hash, tampered).is_err());
    let mut wrong_address = exposed;
    wrong_address.candidate_hash = [0x55; 32];
    assert!(validate_candidate_package_response(exposed_candidate_hash, wrong_address).is_err());
    let fetched = fetch_candidate_package_from_rpc(
        &format!("http://{}", config.rpc.http),
        exposed_candidate_hash,
    )
    .await
    .unwrap();
    assert_eq!(fetched, exposed_package);

    // Exercise candidate distribution across a real OS-process boundary. The
    // producer above and this verifier use completely separate controller,
    // canonical, BMM, and Reth volumes. The verifier starts without candidate
    // bytes and may mutate consensus state only after fetching and validating
    // the producer's content-addressed package.
    #[cfg(all(unix, feature = "process-harness"))]
    {
        // Start a second permissionless producer with completely disjoint
        // durable state. Its empty candidate must differ from the first
        // producer's portal-transaction candidate. The authenticated parent
        // commitment, rather than endpoint or arrival order, chooses what an
        // independent verifier imports.
        let competitor_root = directory.join("competing-producer");
        fs::create_dir_all(&competitor_root).unwrap();
        let competitor_genesis = competitor_root.join("genesis.json");
        fs::copy(&config.genesis_path, &competitor_genesis).unwrap();
        let mut competitor_config = config.clone();
        competitor_config.genesis_path = competitor_genesis;
        competitor_config.volumes = DaemonVolumesV1 {
            root: competitor_root.clone(),
            reth_data: competitor_root.join("reth"),
            controller: competitor_root.join("controller.json"),
            canonical: competitor_root.join("canonical.json"),
            bmm: competitor_root.join("bmm.json"),
        };
        competitor_config.rpc = DaemonRpcV1 {
            http: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), available_loopback_port()),
            ws: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), available_loopback_port()),
        };
        let competitor_config_path = competitor_root.join("assembled-node-config.json");
        fs::write(
            &competitor_config_path,
            serde_json::to_vec_pretty(&competitor_config).unwrap(),
        )
        .unwrap();
        let mut competitor = spawn_packaged_daemon(&competitor_config_path);
        for _ in 0..400 {
            assert!(
                competitor.try_wait().unwrap().is_none(),
                "competing producer exited before submitting its candidate"
            );
            if state.lock().unwrap().submitted_bids.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(state.lock().unwrap().submitted_bids.len(), 2);
        let competing_candidate_hash = proto_hash(
            state.lock().unwrap().submitted_bids[1]
                .critical_hash
                .as_ref()
                .and_then(|value| value.hex.as_deref()),
        )
        .unwrap();
        assert_ne!(competing_candidate_hash, exposed_candidate_hash);

        let committing = loopback_block(
            [0x93; 32],
            anchor.anchor.hash,
            2,
            3,
            Some(exposed_candidate_hash),
        );
        state.lock().unwrap().blocks = vec![genesis.clone(), anchor.clone(), committing];

        let verifier_root = directory.join("independent-verifier");
        fs::create_dir_all(&verifier_root).unwrap();
        let verifier_genesis = verifier_root.join("genesis.json");
        fs::copy(&config.genesis_path, &verifier_genesis).unwrap();
        let mut verifier_config = config.clone();
        verifier_config.genesis_path = verifier_genesis;
        verifier_config.candidate_rpc_endpoints = vec![
            format!("http://{}", competitor_config.rpc.http),
            format!("http://{}", config.rpc.http),
        ];
        verifier_config.private_producer = None;
        verifier_config.volumes = DaemonVolumesV1 {
            root: verifier_root.clone(),
            reth_data: verifier_root.join("reth"),
            controller: verifier_root.join("controller.json"),
            canonical: verifier_root.join("canonical.json"),
            bmm: verifier_root.join("bmm.json"),
        };
        verifier_config.rpc = DaemonRpcV1 {
            http: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), available_loopback_port()),
            ws: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), available_loopback_port()),
        };
        let verifier_config_path = verifier_root.join("assembled-node-config.json");
        fs::write(
            &verifier_config_path,
            serde_json::to_vec_pretty(&verifier_config).unwrap(),
        )
        .unwrap();

        let verifier_rpc = HttpClientBuilder::default()
            .build(format!("http://{}", verifier_config.rpc.http))
            .unwrap();
        let previous_binary = std::env::var_os("EVMDC_PREVIOUS_NODE_BINARY").map(PathBuf::from);
        let mut verifier = if let Some(binary) = previous_binary.as_deref() {
            assert!(binary.is_file(), "previous node binary is absent");
            spawn_packaged_daemon_binary(binary, &verifier_config_path)
        } else {
            spawn_packaged_daemon(&verifier_config_path)
        };
        let mut verifier_head = None;
        for _ in 0..400 {
            if let Some(status) = verifier.try_wait().unwrap() {
                let verifier_controller = JournalStore::open(
                    &verifier_config.volumes.controller,
                    drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
                    BMM_SIDECHAIN_SLOT,
                )
                .unwrap();
                assert_eq!(
                    capture_candidate_execution_witness(
                        &verifier_controller,
                        exposed_package.candidate.parent_anchor,
                    )
                    .unwrap(),
                    exposed_package.execution_witness,
                    "independent verifier exited with {status} after reconstructing a different witness"
                );
                panic!("independent verifier exited before candidate import: {status}");
            }
            if let Ok(number) = verifier_rpc
                .request::<String, _>("eth_blockNumber", rpc_params![])
                .await
                && number == "0x1"
            {
                verifier_head = Some(number);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(verifier_head.as_deref(), Some("0x1"));
        stop_packaged_daemon(&mut verifier);

        let (verifier_bmm, _) = BmmStore::open(
            &verifier_config.volumes.bmm,
            drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
            &mut JournalStore::open(
                &verifier_config.volumes.controller,
                drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
                BMM_SIDECHAIN_SLOT,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            verifier_bmm
                .candidate(exposed_candidate_hash)
                .unwrap()
                .canonical_block_bytes,
            exposed_package.canonical_block_bytes
        );
        drop(verifier_bmm);

        // Restart the independent verifier from its own durable volumes while
        // the producer remains available. No duplicate candidate registration,
        // mint, burn, or canonical import is permitted.
        let generation_before_restart = JournalStore::open(
            &verifier_config.volumes.controller,
            drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
            BMM_SIDECHAIN_SLOT,
        )
        .unwrap()
        .generation();
        let mut restarted_verifier = spawn_packaged_daemon(&verifier_config_path);
        let mut restarted_head = None;
        for _ in 0..400 {
            assert!(
                restarted_verifier.try_wait().unwrap().is_none(),
                "independent verifier exited during restart recovery"
            );
            if let Ok(number) = verifier_rpc
                .request::<String, _>("eth_blockNumber", rpc_params![])
                .await
                && number == "0x1"
            {
                restarted_head = Some(number);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(restarted_head.as_deref(), Some("0x1"));
        stop_packaged_daemon(&mut restarted_verifier);
        let restarted_controller = JournalStore::open(
            &verifier_config.volumes.controller,
            drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
            BMM_SIDECHAIN_SLOT,
        )
        .unwrap();
        assert_eq!(
            restarted_controller.journal().core().canonical_evm_head,
            Some(exposed_candidate_hash)
        );
        assert_eq!(restarted_controller.generation(), generation_before_restart);
        stop_packaged_daemon(&mut competitor);
    }
    drop(rpc);
    shutdown_tx.send(true).unwrap();
    assert_eq!(daemon.await.unwrap().unwrap(), 0);
    let controller = JournalStore::open(
        directory.join("controller.json"),
        drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
        BMM_SIDECHAIN_SLOT,
    )
    .unwrap();
    assert_eq!(controller.journal().core().parents.len(), 1);
    assert_eq!(
        controller.journal().core().parents[0].hash,
        anchor.anchor.hash
    );
    assert!(directory.join("reth/db").is_dir());
    #[cfg(not(all(unix, feature = "process-harness")))]
    assert_eq!(state.lock().unwrap().submitted_bids.len(), 1);
    #[cfg(all(unix, feature = "process-harness"))]
    assert_eq!(state.lock().unwrap().submitted_bids.len(), 2);

    let submitted_candidate = proto_hash(
        state.lock().unwrap().submitted_bids[0]
            .critical_hash
            .as_ref()
            .and_then(|value| value.hex.as_deref()),
    )
    .unwrap();
    let (bmm, _) = BmmStore::open(
        directory.join("bmm.json"),
        drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
        &mut JournalStore::open(
            directory.join("controller.json"),
            drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
            BMM_SIDECHAIN_SLOT,
        )
        .unwrap(),
    )
    .unwrap();
    let package = bmm.candidate(submitted_candidate).unwrap();
    let mut encoded = package.canonical_block_bytes.as_slice();
    let block = Block::decode(&mut encoded).unwrap();
    assert!(encoded.is_empty());
    assert_eq!(block.body.transactions.len(), 1);
    assert_ne!(
        package.candidate.sidecar.withdrawal_root,
        package
            .execution_witness
            .pending_withdrawals_root()
            .unwrap()
    );
    drop(block);
    drop(bmm);

    let committing = loopback_block(
        [0x93; 32],
        anchor.anchor.hash,
        2,
        3,
        Some(submitted_candidate),
    );
    state.lock().unwrap().blocks = vec![genesis.clone(), anchor, committing];
    let (restart_shutdown_tx, restart_shutdown_rx) = tokio::sync::watch::channel(false);
    let restart_config = config.clone();
    let restarted_daemon = tokio::spawn(async move {
        run_private_verifying_daemon_v1(
            restart_config,
            ParentRpcCredentialsV1 {
                username: "user".into(),
                password: "password".into(),
            },
            restart_shutdown_rx,
        )
        .await
    });
    let restarted_rpc = HttpClientBuilder::default()
        .build(format!("http://{}", config.rpc.http))
        .unwrap();
    let mut canonical_block_number = None;
    for _ in 0..200 {
        if let Ok(number) = restarted_rpc
            .request::<String, _>("eth_blockNumber", rpc_params![])
            .await
            && number != "0x0"
        {
            canonical_block_number = Some(number);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(canonical_block_number.as_deref(), Some("0x1"));
    let receipt: serde_json::Value = restarted_rpc
        .request(
            "eth_getTransactionReceipt",
            rpc_params![portal_transaction_hash.clone()],
        )
        .await
        .unwrap();
    assert_eq!(receipt["status"], "0x1");
    assert_eq!(receipt["blockNumber"], "0x1");
    assert_eq!(
        receipt["to"],
        format!("0x{}", hex::encode(WITHDRAWAL_PORTAL_ADDRESS))
    );
    let logs: Vec<serde_json::Value> = restarted_rpc
        .request(
            "eth_getLogs",
            rpc_params![serde_json::json!({
                "address": format!("0x{}", hex::encode(WITHDRAWAL_PORTAL_ADDRESS)),
                "fromBlock": "0x1",
                "toBlock": "latest"
            })],
        )
        .await
        .unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0]["transactionHash"], portal_transaction_hash);
    let fee_history: serde_json::Value = restarted_rpc
        .request("eth_feeHistory", rpc_params!["0x1", "latest", [50]])
        .await
        .unwrap();
    assert_eq!(fee_history["baseFeePerGas"].as_array().unwrap().len(), 2);
    let proof: serde_json::Value = restarted_rpc
        .request(
            "eth_getProof",
            rpc_params![
                format!("0x{}", hex::encode(WITHDRAWAL_PORTAL_ADDRESS)),
                Vec::<String>::new(),
                "latest"
            ],
        )
        .await
        .unwrap();
    assert_eq!(
        proof["address"],
        format!("0x{}", hex::encode(WITHDRAWAL_PORTAL_ADDRESS))
    );
    let trace: serde_json::Value = restarted_rpc
        .request(
            "debug_traceTransaction",
            rpc_params![
                &portal_transaction_hash,
                serde_json::json!({"tracer": "callTracer"})
            ],
        )
        .await
        .unwrap();
    assert_eq!(trace["type"], "CALL");
    if let Some(ready_path) = external_compat_ready.as_ref() {
        let stop_path = ready_path.with_extension("stop");
        assert!(
            !ready_path.exists(),
            "compatibility ready marker already exists"
        );
        assert!(
            !stop_path.exists(),
            "compatibility stop marker already exists"
        );
        let payload = serde_json::to_vec_pretty(&serde_json::json!({
            "schema": "evmdc-external-compat-window-v1",
            "production_authorized": false,
            "rpc_http": format!("http://{}", config.rpc.http),
            "rpc_ws": format!("ws://{}", config.rpc.ws),
            "chain_id": EVM_CHAIN_ID,
            "transaction_hash": portal_transaction_hash,
            "portal_address": format!("0x{}", hex::encode(WITHDRAWAL_PORTAL_ADDRESS)),
            "canonical_block": 1,
            "stop_path": stop_path,
        }))
        .unwrap();
        let mut ready = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(ready_path)
            .unwrap();
        ready.write_all(&payload).unwrap();
        ready.sync_all().unwrap();
        let mut stopped = false;
        for _ in 0..1_200 {
            if stop_path.is_file() {
                stopped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(stopped, "external compatibility window timed out");
        fs::remove_file(stop_path).unwrap();
    }
    if std::env::var_os("EVMDC_ETHERS_COMPAT").is_some() {
        let script =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../e2e/ethers-readonly-compat.mjs");
        let status = Command::new("node")
            .arg(script)
            .arg(format!("http://{}", config.rpc.http))
            .arg(EVM_CHAIN_ID.to_string())
            .arg(&portal_transaction_hash)
            .arg(format!("0x{}", hex::encode(WITHDRAWAL_PORTAL_ADDRESS)))
            .status()
            .unwrap();
        assert!(status.success(), "ethers compatibility client failed");
    }
    if std::env::var_os("EVMDC_HARDHAT_COMPAT").is_some() {
        let e2e = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../e2e");
        let status = Command::new(e2e.join("node_modules/.bin/hardhat"))
            .current_dir(&e2e)
            .args([
                "run",
                "--no-compile",
                "hardhat-compat.ts",
                "--network",
                "evmdc",
            ])
            .env("EVMDC_RPC_URL", format!("http://{}", config.rpc.http))
            .env("EVMDC_TRANSACTION_HASH", &portal_transaction_hash)
            .env(
                "EVMDC_PORTAL_ADDRESS",
                format!("0x{}", hex::encode(WITHDRAWAL_PORTAL_ADDRESS)),
            )
            .status()
            .unwrap();
        assert!(status.success(), "Hardhat compatibility client failed");
    }
    drop(restarted_rpc);
    restart_shutdown_tx.send(true).unwrap();
    assert_eq!(restarted_daemon.await.unwrap().unwrap(), 0);
    let restarted = JournalStore::open(
        directory.join("controller.json"),
        drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
        BMM_SIDECHAIN_SLOT,
    )
    .unwrap();
    assert_eq!(restarted.journal().core().parents.len(), 2);
    assert_eq!(
        restarted.journal().core().canonical_evm_head,
        Some(submitted_candidate)
    );
    assert_eq!(
        restarted
            .journal()
            .core()
            .monetary
            .pending_withdrawal_entries()
            .unwrap()
            .len(),
        1
    );
    let bids_after_commit = state.lock().unwrap().submitted_bids.len();
    assert!((1..=2).contains(&bids_after_commit));
    let committed_bid_hashes: BTreeMap<_, _> = state
        .lock()
        .unwrap()
        .submitted_bids
        .iter()
        .map(|bid| {
            (
                proto_hash(
                    bid.critical_hash
                        .as_ref()
                        .and_then(|value| value.hex.as_deref()),
                )
                .unwrap(),
                (),
            )
        })
        .collect();
    assert_eq!(committed_bid_hashes.len(), bids_after_commit);

    {
        let mut state = state.lock().unwrap();
        state.blocks = vec![genesis, replacement.clone()];
        state.ctip = None;
    }
    let (replacement_shutdown_tx, replacement_shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        replacement_shutdown_tx.send(true).unwrap();
    });
    assert_eq!(
        run_private_verifying_daemon_v1(
            config,
            ParentRpcCredentialsV1 {
                username: "user".into(),
                password: "password".into(),
            },
            replacement_shutdown_rx,
        )
        .await
        .unwrap(),
        0
    );
    let replaced = JournalStore::open(
        directory.join("controller.json"),
        drivechain_reth::daemon::LOCAL_DEV_MANIFEST_ID,
        BMM_SIDECHAIN_SLOT,
    )
    .unwrap();
    assert_eq!(replaced.journal().core().parents.len(), 1);
    assert_eq!(
        replaced.journal().core().parents[0].hash,
        replacement.anchor.hash
    );
    assert_eq!(replaced.journal().core().canonical_evm_head, None);
    assert!(
        replaced
            .journal()
            .core()
            .monetary
            .pending_withdrawal_entries()
            .unwrap()
            .is_empty()
    );
    assert!(state.lock().unwrap().submitted_bids.len() > bids_after_commit);

    enforcer.abort();
    parent_rpc.abort();
    for attempt in 0..20 {
        match fs::remove_dir_all(&directory) {
            Ok(()) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty && attempt < 19 => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => panic!("packaged verifier cleanup failed: {error}"),
        }
    }
}

fn display_hash(hash: Hash32) -> String {
    hex::encode(hash)
}

fn display_work(mut work: Hash32) -> String {
    work.reverse();
    hex::encode(work)
}

#[tokio::test(flavor = "current_thread")]
async fn stock_enforcer_transport_drives_restart_replay_and_reorg_fail_closed() {
    let directory = std::env::temp_dir().join(format!(
        "evmdc-stock-enforcer-transport-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();

    let genesis_hash = [0x90; 32];
    let genesis = loopback_block(genesis_hash, [0; 32], 0, 1, None);
    let anchor = loopback_block(PARENT_ANCHOR, genesis_hash, 1, 2, None);
    let description = b"evmdc-slot-6-protocol-1".to_vec();
    let state = Arc::new(Mutex::new(LoopbackEnforcerState {
        blocks: vec![genesis.clone(), anchor.clone()],
        network: main::Network::Signet,
        proposal_description: description.clone(),
        activation_height: 1,
        ctip: None,
        stream_events: Vec::new(),
        fail_range: false,
        malformed_range: false,
        fail_bid: false,
        bid_txid: [0x77; 32],
        submitted_bids: Vec::new(),
        broadcast_bundles: Vec::new(),
    }));
    let (endpoint, server) = spawn_loopback_enforcer(state.clone()).await;
    let expected = ExpectedIdentity {
        parent_genesis: genesis_hash,
        slot: BMM_SIDECHAIN_SLOT,
        proposal_hash: proposal_hash(&description),
    };
    let config = ParentEnforcerConfigV1 {
        interface_version: PARENT_ENFORCER_INTERFACE_VERSION,
        expected,
        expected_network: "NETWORK_SIGNET".into(),
        expected_activation_height: 1,
        bootstrap_hash: genesis_hash,
        bootstrap_height: 0,
        max_history: 16,
        require_submissions: true,
        require_bundle_broadcast: true,
        require_bundle_details: false,
    };
    let parent_view = LoopbackParentView {
        state: state.clone(),
        genesis: genesis_hash,
    };

    let key_pair = deterministic_key_pair();
    let sender = public_key_to_address(key_pair.public_key());
    let spec = chain_spec(sender);
    let factory = open_persistent_factory(&directory.join("reth"), spec.clone());
    save_genesis(&factory, spec.clone());
    let paths = PersistentLiveNodePaths::new(directory.join("node"));
    fs::create_dir_all(paths.controller.parent().unwrap()).unwrap();
    let manifest = "stock-enforcer-transport-v1";
    let (mut node, recovery) =
        PersistentLiveNode::open(&factory, &paths, manifest, environment_config()).unwrap();
    assert_eq!(recovery, Default::default());
    let mut transport =
        StockEnforcerTransportV1::connect(&endpoint, parent_view.clone(), config.clone())
            .await
            .unwrap();
    assert!(transport.identity().capabilities.bundle_broadcast);
    assert!(transport.capabilities().bundle_broadcast);
    assert!(matches!(
        transport.prepare_reconcile(node.controller()).await.unwrap(),
        AuthenticatedParentPlanV1::Extend { ref records }
            if records.len() == 1 && !records[0].raw_enforcer_response.is_empty()
    ));
    assert!(matches!(
        transport.reconcile(&mut node).await.unwrap(),
        ParentReconcileOutcome::Extended { connected: 1, .. }
    ));
    assert_eq!(
        node.controller()
            .journal()
            .core()
            .parents
            .last()
            .unwrap()
            .hash,
        PARENT_ANCHOR
    );
    let evidence: AuthenticatedParentEvidenceV1 = serde_json::from_slice(
        &node
            .controller()
            .journal()
            .core()
            .parents
            .last()
            .unwrap()
            .raw_enforcer_response,
    )
    .unwrap();
    assert_eq!(
        evidence.interface_version,
        PARENT_ENFORCER_INTERFACE_VERSION
    );
    assert_eq!(evidence.block_hash, PARENT_ANCHOR);
    assert!(!evidence.range_response.is_empty());
    assert!(!evidence.bmm_response.is_empty());

    let candidate_a_transaction = sign_tx_with_key_pair(
        key_pair,
        Transaction::Legacy(TxLegacy {
            chain_id: Some(EVM_CHAIN_ID),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 50_000,
            to: TxKind::Call(Address::repeat_byte(0x55)),
            value: U256::from(1),
            input: Bytes::new(),
        }),
    )
    .try_into_recovered()
    .unwrap();
    let candidate_a = build_production_candidate(
        &factory,
        node.controller(),
        environment_config(),
        ExecutionPlan {
            batch: SystemOperationBatch {
                parent_hash: PARENT_ANCHOR,
                operations: Vec::new(),
            },
            settlements: Vec::new(),
        },
        Address::repeat_byte(0x55),
        vec![candidate_a_transaction],
    )
    .unwrap();
    node.prepare_candidate(candidate_a.clone()).unwrap();
    let candidate_b = build_candidate_with_target(
        &factory,
        spec.clone(),
        node.controller(),
        &key_pair,
        Address::repeat_byte(0x56),
    );
    node.prepare_candidate(candidate_b.clone()).unwrap();
    let request = BidRequest {
        candidate_hash: candidate_a.candidate.hash,
        side_height: 1,
        value_parent_atomic: 7,
        previous_side_hash: [0; 32],
    };
    assert_eq!(
        transport.submit_bid(&mut node, request).await.unwrap(),
        [0x77; 32]
    );
    assert_eq!(state.lock().unwrap().submitted_bids.len(), 1);
    state.lock().unwrap().fail_bid = true;
    let ambiguous_request = BidRequest {
        candidate_hash: candidate_b.candidate.hash,
        side_height: 1,
        value_parent_atomic: 9,
        previous_side_hash: [0; 32],
    };
    assert!(
        transport
            .submit_bid(&mut node, ambiguous_request)
            .await
            .is_err()
    );
    assert!(matches!(
        node.bmm().bid_state(candidate_b.candidate.hash),
        Some(BidState::Submitting { .. })
    ));
    state.lock().unwrap().fail_bid = false;
    transport.broadcast_bundle(vec![1, 2, 3]).await.unwrap();
    assert_eq!(state.lock().unwrap().broadcast_bundles, vec![vec![1, 2, 3]]);
    assert!(matches!(
        transport.require_bundle_details(),
        Err(ParentTransportError::Capability)
    ));

    let committing_a = loopback_block(
        COMMITTING_PARENT_A,
        PARENT_ANCHOR,
        2,
        3,
        Some(candidate_a.candidate.hash),
    );
    {
        let mut state = state.lock().unwrap();
        state.blocks = vec![genesis.clone(), anchor.clone(), committing_a.clone()];
        state.stream_events = vec![connect_event(&committing_a)];
    }
    let mut stream = transport.subscribe().await.unwrap();
    let event = stream.next().await.unwrap().unwrap();
    assert!(matches!(
        transport
            .apply_stream_event(&mut node, event)
            .await
            .unwrap(),
        ParentReconcileOutcome::Extended { connected: 1, .. }
    ));
    assert_eq!(
        node.canonical().canonical_head().hash,
        candidate_a.candidate.hash
    );

    drop(stream);
    drop(transport);
    drop(node);
    let (mut node, recovery) =
        PersistentLiveNode::open(&factory, &paths, manifest, environment_config()).unwrap();
    assert_eq!(recovery, Default::default());
    let mut transport =
        StockEnforcerTransportV1::connect(&endpoint, parent_view.clone(), config.clone())
            .await
            .unwrap();
    assert_eq!(
        transport.reconcile(&mut node).await.unwrap(),
        ParentReconcileOutcome::UpToDate
    );

    let generation = node.controller().generation();
    let canonical_hash = node.canonical().canonical_head().hash;
    let interrupted = loopback_block([0xc1; 32], COMMITTING_PARENT_A, 3, 4, None);
    {
        let mut state = state.lock().unwrap();
        state.blocks.push(interrupted.clone());
        state.fail_range = true;
    }
    assert!(matches!(
        transport.reconcile(&mut node).await,
        Err(ParentTransportError::Adapter(AdapterError::Unavailable))
    ));
    assert_eq!(node.controller().generation(), generation);
    assert_eq!(node.canonical().canonical_head().hash, canonical_hash);

    {
        let mut state = state.lock().unwrap();
        state.fail_range = false;
        state.malformed_range = true;
    }
    assert!(matches!(
        transport.reconcile(&mut node).await,
        Err(ParentTransportError::Adapter(AdapterError::Malformed))
    ));
    assert_eq!(node.controller().generation(), generation);
    {
        let mut state = state.lock().unwrap();
        state.malformed_range = false;
        state.blocks.pop();
        state.network = main::Network::Mainnet;
    }
    assert!(matches!(
        StockEnforcerTransportV1::connect(&endpoint, parent_view.clone(), config.clone()).await,
        Err(ParentTransportError::Identity)
    ));
    assert_eq!(node.controller().generation(), generation);

    {
        let mut state = state.lock().unwrap();
        state.network = main::Network::Signet;
        state
            .blocks
            .push(loopback_block([0xd1; 32], COMMITTING_PARENT_A, 4, 4, None));
    }
    assert!(matches!(
        transport.reconcile(&mut node).await,
        Err(ParentTransportError::Adapter(
            AdapterError::DiscontinuousRange
        ))
    ));
    assert_eq!(node.controller().generation(), generation);

    {
        let mut state = state.lock().unwrap();
        state.blocks.pop();
        let mut stale = interrupted.clone();
        stale.lookup_commitment = Some([0xee; 32]);
        state.blocks.push(stale);
    }
    assert!(matches!(
        transport.reconcile(&mut node).await,
        Err(ParentTransportError::InconsistentHistory)
    ));
    assert_eq!(node.controller().generation(), generation);
    {
        let mut wrong_proposal = config.clone();
        wrong_proposal.expected.proposal_hash = [0xfe; 32];
        assert!(
            StockEnforcerTransportV1::connect(&endpoint, parent_view.clone(), wrong_proposal)
                .await
                .is_err()
        );
        let mut unavailable_details = config.clone();
        unavailable_details.require_bundle_details = true;
        assert!(matches!(
            StockEnforcerTransportV1::connect(&endpoint, parent_view.clone(), unavailable_details)
                .await,
            Err(ParentTransportError::Capability)
        ));
        assert!(matches!(
            StockEnforcerTransportV1::connect(
                &endpoint,
                MismatchingParentView {
                    inner: parent_view.clone(),
                    mismatch_height: 3,
                },
                config.clone()
            )
            .await,
            Err(ParentTransportError::Adapter(AdapterError::TipDisagreement))
        ));
    }
    assert_eq!(node.controller().generation(), generation);

    let committing_b = loopback_block(
        COMMITTING_PARENT_B,
        PARENT_ANCHOR,
        2,
        4,
        Some(candidate_b.candidate.hash),
    );
    {
        let mut state = state.lock().unwrap();
        state.blocks = vec![genesis.clone(), anchor.clone(), committing_b.clone()];
        state.stream_events = vec![
            disconnect_event(COMMITTING_PARENT_A),
            connect_event(&committing_b),
        ];
    }
    let mut stream = transport.subscribe().await.unwrap();
    let disconnect = stream.next().await.unwrap().unwrap();
    assert!(matches!(
        transport
            .apply_stream_event(&mut node, disconnect)
            .await
            .unwrap(),
        ParentReconcileOutcome::Replaced {
            disconnected: 1,
            connected: 1,
            ..
        }
    ));
    assert_eq!(
        node.canonical().canonical_head().hash,
        candidate_b.candidate.hash
    );
    assert_eq!(
        node.controller()
            .journal()
            .core()
            .parents
            .last()
            .unwrap()
            .hash,
        COMMITTING_PARENT_B
    );

    let duplicate = stream.next().await.unwrap().unwrap();
    let generation = node.controller().generation();
    assert!(matches!(
        transport.apply_stream_event(&mut node, duplicate).await,
        Err(ParentTransportError::InconsistentHistory)
    ));
    assert_eq!(node.controller().generation(), generation);
    drop(stream);
    drop(transport);
    drop(node);

    let (mut node, recovery) =
        PersistentLiveNode::open(&factory, &paths, manifest, environment_config()).unwrap();
    assert_eq!(recovery, Default::default());
    let mut transport = StockEnforcerTransportV1::connect(&endpoint, parent_view, config)
        .await
        .unwrap();
    assert_eq!(
        transport.reconcile(&mut node).await.unwrap(),
        ParentReconcileOutcome::UpToDate
    );
    assert_eq!(
        node.canonical().canonical_head().hash,
        candidate_b.candidate.hash
    );
    assert_eq!(
        factory.block_hash(1).unwrap().unwrap().0,
        candidate_b.candidate.hash
    );

    server.abort();
    drop(transport);
    drop(node);
    drop(factory);
    fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn stock_enforcer_drives_real_reth_tree_executor_connect_and_replacement() {
    let directory = std::env::temp_dir().join(format!(
        "evmdc-stock-reth-tree-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&directory).unwrap();
    let parent_genesis = [0x70; 32];
    let genesis = loopback_block(parent_genesis, [0; 32], 0, 1, None);
    let anchor = loopback_block(PARENT_ANCHOR, parent_genesis, 1, 2, None);
    let description = b"evmdc-real-tree-slot-6".to_vec();
    let state = Arc::new(Mutex::new(LoopbackEnforcerState {
        blocks: vec![genesis.clone(), anchor.clone()],
        network: main::Network::Signet,
        proposal_description: description.clone(),
        activation_height: 1,
        ctip: None,
        stream_events: Vec::new(),
        fail_range: false,
        malformed_range: false,
        fail_bid: false,
        bid_txid: [0x77; 32],
        submitted_bids: Vec::new(),
        broadcast_bundles: Vec::new(),
    }));
    let (endpoint, server) = spawn_loopback_enforcer(state.clone()).await;
    let config = ParentEnforcerConfigV1 {
        interface_version: PARENT_ENFORCER_INTERFACE_VERSION,
        expected: ExpectedIdentity {
            parent_genesis,
            slot: BMM_SIDECHAIN_SLOT,
            proposal_hash: proposal_hash(&description),
        },
        expected_network: "NETWORK_SIGNET".into(),
        expected_activation_height: 1,
        bootstrap_hash: parent_genesis,
        bootstrap_height: 0,
        max_history: 16,
        require_submissions: false,
        require_bundle_broadcast: true,
        require_bundle_details: false,
    };
    let parent_view = LoopbackParentView {
        state: state.clone(),
        genesis: parent_genesis,
    };

    let key_pair = deterministic_key_pair();
    let sender = public_key_to_address(key_pair.public_key());
    let spec = chain_spec(sender);
    let execution_factory = create_test_provider_factory_with_chain_spec(spec.clone());
    save_genesis(&execution_factory, spec.clone());
    let mut node_config = NodeConfig::new(spec.clone())
        .with_datadir_args(DatadirArgs {
            datadir: MaybePlatformPath::<DataDirPath>::from(directory.join("node-data")),
            static_files_path: Some(directory.join("node-static")),
            rocksdb_path: Some(directory.join("node-rocksdb")),
            pprof_dumps_path: Some(directory.join("node-pprof")),
        })
        .with_unused_ports();
    node_config.rpc.http = true;
    node_config.rpc.ws = true;
    node_config.rpc.ipcdisable = true;
    node_config.rpc.disable_auth_server = true;
    node_config.network.discovery.disable_discovery = true;
    node_config.network.trusted_only = true;
    node_config.network.bootnodes = Some(Vec::new());
    node_config.network.no_persist_peers = true;
    node_config.network.disable_tx_gossip = true;
    node_config
        .engine
        .always_process_payload_attributes_on_canonical_head = true;
    node_config.engine.allow_unwind_canonical_header = true;
    node_config.engine.persistence_threshold = 0;
    node_config.engine.persistence_backpressure_threshold = 1;
    node_config.engine.memory_block_buffer_target = 0;
    let database = reth_db::test_utils::create_test_rw_db_with_datadir(directory.join("reth"));
    let (ingress, payload_service) = drivechain_payload_service(8);
    let handle = NodeBuilder::new(node_config)
        .with_database(database)
        .with_launch_context(reth_tasks::Runtime::test())
        .launch_node(DrivechainNodeV1::new(payload_service))
        .await
        .unwrap();
    let tree = RethCanonicalTreePortV1::new(
        ingress,
        handle.node.add_ons_handle.beacon_engine_handle.clone(),
    );
    let durable = RethDurableCanonicalView::new(&handle.node.provider);
    let paths = PersistentLiveNodePaths::new(directory.join("tree-state"));
    let (core, recovery) = TreeLiveNodeCore::open(
        &mut RethDurableCanonicalView::new(&handle.node.provider),
        &paths,
        "stock-real-tree-v1",
    )
    .unwrap();
    assert_eq!(recovery, Default::default());
    let backend = RethCanonicalTreeBackendV1::new(RethCanonicalTreeBackendConfigV1 {
        rehydrator: EthereumExecutedBlockRehydrator::new(&execution_factory, environment_config()),
        database: &durable,
        provider: &handle.node.provider,
        pool: &handle.node.pool,
        tree: &tree,
        notification_state: handle.node.provider.canonical_in_memory_state(),
        notifications: handle.node.provider.subscribe_to_canonical_state(),
        persisted: handle.node.provider.subscribe_persisted_block(),
        marker_path: directory.join("tree-transition.json"),
        notification_timeout: Duration::from_secs(10),
        rpc_head: || -> Result<CanonicalHead, std::io::Error> {
            let number = handle.node.provider.last_block_number().unwrap();
            let hash = handle.node.provider.block_hash(number).unwrap().unwrap();
            let header = handle
                .node
                .provider
                .header_by_number(number)
                .unwrap()
                .unwrap();
            Ok(CanonicalHead {
                hash: hash.0,
                number,
                state_root: header.state_root.0,
                receipts_root: header.receipts_root.0,
            })
        },
        node: PhantomData::<MockNodeTypesWithDB<DatabaseEnv>>,
    });
    let mut executor = AssembledTreePlanExecutorV1::new(core, backend);
    let mut transport = StockEnforcerTransportV1::connect(&endpoint, parent_view, config)
        .await
        .unwrap();
    assert!(matches!(
        transport.reconcile_tree(&mut executor).await.unwrap(),
        ParentReconcileOutcome::Extended { connected: 1, .. }
    ));

    let candidate_a = build_candidate_with_target(
        &execution_factory,
        spec.clone(),
        executor.core().controller(),
        &key_pair,
        Address::repeat_byte(0x71),
    );
    executor
        .core_mut()
        .prepare_candidate(candidate_a.clone())
        .unwrap();
    let candidate_b = build_candidate_with_target(
        &execution_factory,
        spec,
        executor.core().controller(),
        &key_pair,
        Address::repeat_byte(0x72),
    );
    executor
        .core_mut()
        .prepare_candidate(candidate_b.clone())
        .unwrap();
    let parent_a = loopback_block(
        COMMITTING_PARENT_A,
        PARENT_ANCHOR,
        2,
        3,
        Some(candidate_a.candidate.hash),
    );
    {
        let mut state = state.lock().unwrap();
        state.blocks.push(parent_a.clone());
        state.stream_events = vec![connect_event(&parent_a)];
    }
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let shutdown_task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        shutdown_tx.send(true).unwrap();
    });
    assert_eq!(
        transport
            .run_tree_event_loop_until_shutdown(
                &mut executor,
                &shutdown_rx,
                Duration::from_millis(10),
            )
            .await
            .unwrap(),
        1
    );
    shutdown_task.await.unwrap();
    assert_eq!(
        executor.core().canonical().canonical_head(),
        &candidate_a.block.head
    );

    let parent_b = loopback_block(
        COMMITTING_PARENT_B,
        PARENT_ANCHOR,
        2,
        4,
        Some(candidate_b.candidate.hash),
    );
    {
        let mut state = state.lock().unwrap();
        state.blocks = vec![genesis, anchor, parent_b.clone()];
        state.stream_events = vec![
            disconnect_event(COMMITTING_PARENT_A),
            connect_event(&parent_b),
        ];
    }
    assert!(matches!(
        transport
            .reconcile_next_stream_event(&mut executor)
            .await
            .unwrap(),
        ParentReconcileOutcome::Replaced {
            disconnected: 1,
            connected: 1,
            ..
        }
    ));
    assert_eq!(
        executor.core().canonical().canonical_head(),
        &candidate_b.block.head
    );
    assert_eq!(
        RethDurableCanonicalView::new(&handle.node.provider)
            .canonical_head()
            .unwrap(),
        candidate_b.block.head
    );
    assert_eq!(
        executor
            .core()
            .controller()
            .journal()
            .core()
            .parents
            .last()
            .unwrap()
            .hash,
        COMMITTING_PARENT_B
    );
    server.abort();
    drop(transport);
    drop(executor);
    drop(handle);
    fs::remove_dir_all(directory).unwrap();
}
