use std::{collections::BTreeMap, fs, sync::Arc};

use alloy_consensus::TxLegacy;
use alloy_eips::BlockHashOrNumber;
use alloy_genesis::{ChainConfig, Genesis, GenesisAccount};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, keccak256};
use drivechain_controller::{
    journal::{CandidateRecord, JournalStore, ParentRecord, Transition},
    portal::{AuthenticatedPortalLog, WITHDRAWAL_PORTAL_ADDRESS},
};
use drivechain_reth::{
    EVM_CHAIN_ID,
    bmm::BMM_METADATA_VERSION,
    canonical_persistence::{
        CanonicalBlockRecord, CanonicalCoordinator, CanonicalHead, CanonicalMutation, CommitOutcome,
    },
    pending_storage_key,
    reth_canonical_database::RethCanonicalDatabase,
};
use drivechain_types::{DrivechainBlockSidecar, SystemOperationBatch};
use reth_chain_state::{ComputedTrieData, ExecutedBlock};
use reth_ethereum::{
    Block, Transaction, calculate_receipt_root_no_memo,
    chainspec::{Chain, ChainSpec},
    evm::{
        EthEvmConfig,
        primitives::{
            ConfigureEvm, Evm, NextBlockEnvAttributes,
            execute::{BlockBuilder, BlockExecutor},
        },
        revm::{
            Database,
            database::StateProviderDatabase,
            db::{State, states::plain_account::PlainStorage},
            state::{AccountInfo, Bytecode},
        },
    },
    primitives::{SealedBlock, SignedTransaction, crypto::secp256k1::public_key_to_address},
    provider::{
        BlockHashReader, HeaderProvider, ReceiptProvider, SaveBlocksMode, StateProvider,
        test_utils::{create_test_provider_factory_with_chain_spec, insert_genesis},
    },
};
use reth_execution_types::{BlockExecutionOutput, BlockExecutionResult};
use reth_testing_utils::generators::{self, sign_tx_with_key_pair};

const REQUEST_WEI: u128 = 1_000_000_000_000_000;
const PARENT_ANCHOR: [u8; 32] = [0xa1; 32];
const BMM_PARENT_A: [u8; 32] = [0xa2; 32];
const BMM_PARENT_B: [u8; 32] = [0xa3; 32];

fn portal_runtime() -> Bytes {
    let artifact: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../e2e/out/WithdrawalPortal.sol/WithdrawalPortal.json"
    ))
    .unwrap();
    let object = artifact["deployedBytecode"]["object"]
        .as_str()
        .unwrap()
        .strip_prefix("0x")
        .unwrap_or_else(|| artifact["deployedBytecode"]["object"].as_str().unwrap());
    Bytes::from(alloy_primitives::hex::decode(object).unwrap())
}

fn chain_spec(sender: Address) -> Arc<ChainSpec> {
    let mut alloc = BTreeMap::new();
    alloc.insert(
        Address::from(WITHDRAWAL_PORTAL_ADDRESS),
        GenesisAccount {
            nonce: Some(1),
            code: Some(portal_runtime()),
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

fn preload_accounts<DB: Database>(state: &mut State<DB>, sender: Address) {
    let runtime = portal_runtime();
    state.insert_account_with_storage(
        Address::from(WITHDRAWAL_PORTAL_ADDRESS),
        AccountInfo {
            nonce: 1,
            code_hash: keccak256(&runtime),
            code: Some(Bytecode::new_raw(runtime)),
            ..Default::default()
        },
        PlainStorage::default(),
    );
    state.insert_account(
        sender,
        AccountInfo {
            balance: U256::from(100_000_000_000_000_000_u128),
            ..Default::default()
        },
    );
}

fn parent(
    hash: [u8; 32],
    previous_hash: [u8; 32],
    height: u32,
    commitment: Option<[u8; 32]>,
) -> ParentRecord {
    ParentRecord {
        hash,
        previous_hash,
        height,
        timestamp: 1_750_000_000 + u64::from(height),
        cumulative_work: [height as u8; 32],
        bmm_commitment: commitment,
        events: Vec::new(),
        ctip_after: None,
        raw_enforcer_response: vec![height as u8],
    }
}

struct BuiltBranch {
    executed: ExecutedBlock,
    record: CanonicalBlockRecord,
    request_id: [u8; 32],
    candidate: CandidateRecord,
    batch: SystemOperationBatch,
}

fn build_branch(
    provider: &dyn StateProvider,
    spec: Arc<ChainSpec>,
    key_pair: &secp256k1::Keypair,
    destination_byte: u8,
    drivechain_byte: u8,
) -> BuiltBranch {
    let sender = public_key_to_address(key_pair.public_key());
    let parent = spec.sealed_genesis_header();
    let mut state = State::builder()
        .with_database(StateProviderDatabase::new(provider))
        .with_bundle_update()
        .build();
    preload_accounts(&mut state, sender);
    let signed = sign_tx_with_key_pair(
        *key_pair,
        Transaction::Legacy(TxLegacy {
            chain_id: Some(EVM_CHAIN_ID),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 500_000,
            to: TxKind::Call(Address::from(WITHDRAWAL_PORTAL_ADDRESS)),
            value: U256::from(REQUEST_WEI),
            input: request_calldata(&p2wpkh(destination_byte)),
        }),
    );
    let recovered = signed.try_into_recovered().unwrap();
    let tx_hash = recovered.tx_hash().0;
    let evm = EthEvmConfig::new(spec);
    let mut builder = evm
        .builder_for_next_block(
            &mut state,
            &parent,
            NextBlockEnvAttributes {
                timestamp: parent.timestamp + 1,
                suggested_fee_recipient: Address::ZERO,
                prev_randao: B256::ZERO,
                gas_limit: 30_000_000,
                parent_beacon_block_root: Some(B256::ZERO),
                withdrawals: Some(Default::default()),
                extra_data: Bytes::new(),
                slot_number: None,
            },
        )
        .unwrap();
    builder.apply_pre_execution_changes().unwrap();
    builder.execute_transaction(recovered).unwrap();
    let receipt = &builder.executor().receipts()[0];
    let executed_log = &receipt.logs[0];
    let authenticated = AuthenticatedPortalLog {
        chain_id: EVM_CHAIN_ID,
        evm_block_number: 1,
        transaction_index: 0,
        evm_tx_hash: tx_hash,
        evm_log_index: 0,
        contract_address: *executed_log.address.0,
        receipt_succeeded: receipt.success,
        topics: executed_log
            .data
            .topics()
            .iter()
            .map(|topic| topic.0)
            .collect(),
        data: executed_log.data.data.to_vec(),
    };
    let extracted = drivechain_reth::apply_portal_requests(
        builder.evm_mut().db_mut(),
        &[authenticated],
        U256::ZERO,
    )
    .unwrap();
    let request_id = extracted[0].request_id;
    let outcome = builder.finish(provider, None).unwrap();
    assert_eq!(
        outcome.block.receipts_root,
        calculate_receipt_root_no_memo(&outcome.execution_result.receipts)
    );
    let execution_output = BlockExecutionOutput {
        result: outcome.execution_result,
        state: state.bundle_state.clone(),
    };
    let trie_data = ComputedTrieData {
        hashed_state: Arc::new(outcome.hashed_state.into_sorted()),
        trie_updates: Arc::new(outcome.trie_updates.into_sorted()),
        anchored_trie_input: None,
    };
    let hash = outcome.block.hash().0;
    let batch = SystemOperationBatch {
        parent_hash: PARENT_ANCHOR,
        operations: Vec::new(),
    };
    let sidecar = DrivechainBlockSidecar {
        protocol_version: 2,
        parent_anchor: PARENT_ANCHOR,
        drivechain_root: [drivechain_byte; 32],
        system_operations_root: batch.root().unwrap(),
        withdrawal_root: request_id,
        active_m6id: None,
    };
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
    BuiltBranch {
        executed: ExecutedBlock::new(
            Arc::new(outcome.block),
            Arc::new(execution_output),
            trie_data,
        ),
        record,
        request_id,
        candidate: CandidateRecord {
            hash,
            parent_evm_hash: [0; 32],
            number: 1,
            parent_anchor: PARENT_ANCHOR,
            sidecar,
        },
        batch,
    }
}

fn register_candidate(controller: &mut JournalStore, branch: &BuiltBranch, bmm_parent: [u8; 32]) {
    controller
        .apply(Transition::RegisterCandidate {
            candidate: branch.candidate.clone(),
        })
        .unwrap();
    controller
        .apply(Transition::RecordSystemBatch {
            candidate_hash: branch.record.head.hash,
            batch: branch.batch.clone(),
        })
        .unwrap();
    controller
        .apply(Transition::ConnectParent {
            record: parent(bmm_parent, PARENT_ANCHOR, 2, Some(branch.record.head.hash)),
        })
        .unwrap();
}

#[test]
fn real_provider_import_restart_unwind_and_competing_branch_preserve_escrow() {
    let key_pair = generators::generate_key(&mut generators::rng());
    let sender = public_key_to_address(key_pair.public_key());
    let spec = chain_spec(sender);
    let factory = create_test_provider_factory_with_chain_spec(spec.clone());
    let genesis_root = insert_genesis(&factory, spec.clone()).unwrap();
    assert_eq!(genesis_root, spec.genesis_header().state_root);
    let genesis_block =
        SealedBlock::<Block>::from_sealed_parts(spec.sealed_genesis_header(), Default::default())
            .try_recover()
            .unwrap();
    let genesis_executed = ExecutedBlock::new(
        Arc::new(genesis_block),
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
    let genesis_writer = factory.provider_rw().unwrap();
    genesis_writer
        .save_blocks(vec![genesis_executed], SaveBlocksMode::Full)
        .unwrap();
    genesis_writer.commit().unwrap();
    let genesis = CanonicalHead {
        hash: spec.genesis_hash().0,
        number: 0,
        state_root: genesis_root.0,
        receipts_root: spec.genesis_header().receipts_root.0,
    };
    let branch_provider = factory.latest().unwrap();
    let branch_a = build_branch(
        branch_provider.as_ref(),
        spec.clone(),
        &key_pair,
        0x11,
        0x31,
    );
    let branch_b = build_branch(
        branch_provider.as_ref(),
        spec.clone(),
        &key_pair,
        0x22,
        0x32,
    );
    drop(branch_provider);
    assert_ne!(branch_a.record.head.hash, branch_b.record.head.hash);
    assert_ne!(branch_a.request_id, branch_b.request_id);

    let directory = std::env::temp_dir().join(format!("evmdc-real-import-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir(&directory).unwrap();
    let mut controller =
        JournalStore::open(directory.join("controller.json"), "manifest-v1", 6).unwrap();
    let canonical_path = directory.join("canonical.json");
    controller
        .apply(Transition::ConnectParent {
            record: parent(PARENT_ANCHOR, [0; 32], 1, None),
        })
        .unwrap();
    register_candidate(&mut controller, &branch_a, BMM_PARENT_A);

    let mut database = RethCanonicalDatabase::new(&factory);
    database.stage_import(branch_a.executed.clone()).unwrap();
    let (mut coordinator, recovery) = CanonicalCoordinator::open(
        &canonical_path,
        "manifest-v1",
        &mut database,
        &mut controller,
    )
    .unwrap();
    assert_eq!(recovery, None);
    assert_eq!(
        coordinator
            .commit(
                &mut database,
                &mut controller,
                CanonicalMutation::Import {
                    block: branch_a.record.clone(),
                },
                vec![Transition::Canonicalize {
                    candidate_hash: branch_a.record.head.hash,
                }],
            )
            .unwrap(),
        CommitOutcome::Applied
    );
    assert_eq!(
        factory.block_hash(1).unwrap().unwrap().0,
        branch_a.record.head.hash
    );
    let stored_header = factory.header_by_number(1).unwrap().unwrap();
    assert_eq!(stored_header.state_root.0, branch_a.record.head.state_root);
    assert_eq!(
        stored_header.receipts_root.0,
        branch_a.record.head.receipts_root
    );
    assert_eq!(
        factory
            .receipts_by_block(BlockHashOrNumber::Number(1))
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    drop(database);
    {
        let provider = factory.latest().unwrap();
        let mut state = StateProviderDatabase::new(provider.as_ref());
        assert_eq!(
            state
                .storage(
                    Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                    pending_storage_key(branch_a.request_id),
                )
                .unwrap(),
            U256::from(REQUEST_WEI)
        );
    }

    let mut database = RethCanonicalDatabase::new(&factory);
    drop(coordinator);
    let (mut coordinator, recovery) = CanonicalCoordinator::open(
        &canonical_path,
        "manifest-v1",
        &mut database,
        &mut controller,
    )
    .unwrap();
    assert_eq!(recovery, None);
    coordinator
        .commit(
            &mut database,
            &mut controller,
            CanonicalMutation::Unwind {
                target: genesis.clone(),
            },
            vec![
                Transition::DisconnectParent {
                    hash: BMM_PARENT_A,
                    raw_enforcer_response: vec![0xdd],
                },
                Transition::RegisterCandidate {
                    candidate: branch_b.candidate.clone(),
                },
                Transition::RecordSystemBatch {
                    candidate_hash: branch_b.record.head.hash,
                    batch: branch_b.batch.clone(),
                },
                Transition::ConnectParent {
                    record: parent(
                        BMM_PARENT_B,
                        PARENT_ANCHOR,
                        2,
                        Some(branch_b.record.head.hash),
                    ),
                },
            ],
        )
        .unwrap();
    assert_eq!(factory.block_hash(1).unwrap(), None);
    assert_eq!(
        factory
            .receipts_by_block(BlockHashOrNumber::Number(1))
            .unwrap(),
        None
    );

    database.stage_import(branch_b.executed.clone()).unwrap();
    coordinator
        .commit(
            &mut database,
            &mut controller,
            CanonicalMutation::Import {
                block: branch_b.record.clone(),
            },
            vec![Transition::Canonicalize {
                candidate_hash: branch_b.record.head.hash,
            }],
        )
        .unwrap();
    assert_eq!(coordinator.canonical_head(), &branch_b.record.head);
    drop(database);
    {
        let provider = factory.latest().unwrap();
        let mut state = StateProviderDatabase::new(provider.as_ref());
        assert_eq!(
            state
                .storage(
                    Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                    pending_storage_key(branch_a.request_id),
                )
                .unwrap(),
            U256::ZERO
        );
        assert_eq!(
            state
                .storage(
                    Address::from(WITHDRAWAL_PORTAL_ADDRESS),
                    pending_storage_key(branch_b.request_id),
                )
                .unwrap(),
            U256::from(REQUEST_WEI)
        );
        assert_eq!(
            state
                .basic(Address::from(WITHDRAWAL_PORTAL_ADDRESS))
                .unwrap()
                .unwrap()
                .balance,
            U256::from(REQUEST_WEI)
        );
    }
    fs::remove_dir_all(directory).unwrap();
}
