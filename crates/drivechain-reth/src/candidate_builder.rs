//! Deterministic construction of a BMM candidate from authenticated inputs.
//!
//! It executes the complete authenticated settlement/deposit plan and a frozen
//! ordered ordinary-transaction snapshot through pinned Reth, producing the
//! exact block bytes and roots later used for rehydration.

use std::collections::BTreeMap;

use alloy_consensus::{
    BlockHeader, Transaction as _, TxReceipt as _, TxType, transaction::Recovered,
};
use alloy_primitives::{Address, B256, Bytes, U256};
use drivechain_controller::{
    journal::{
        CandidateRecord, DecodedBundleParentEvent, Journal, JournalStore, Transition,
        decode_bundle_parent_event,
    },
    m6::transaction_id,
    portal::{WITHDRAWAL_PORTAL_ADDRESS, WITHDRAWAL_REQUESTED_TOPIC},
};
use drivechain_engine::{
    ExecutionPlan, SettlementMember, SettlementResolution, WEI_PER_PARENT_ATOMIC_UNIT,
    block_environment::{
        BLOCK_ENVIRONMENT_VERSION, BlockEnvironmentConfigV1, BlockEnvironmentInputV1,
        TransactionTypeV1, TransactionValidationInputV1, derive_block_environment,
        validate_transaction_policy,
    },
};
use drivechain_types::{
    BundleOutcome, Cursor, Deposit, DrivechainBlockSidecar, DrivechainMetadataV3, ParentEventTag,
    PendingWithdrawalEntry, SystemOperation, SystemOperationBatch, pending_withdrawals_root,
};
use reth_ethereum::{
    TransactionSigned, calculate_receipt_root_no_memo,
    evm::{
        EthEvmConfig,
        primitives::{
            ConfigureEvm, Evm, NextBlockEnvAttributes,
            execute::{BlockBuilder, BlockExecutor},
        },
        revm::{database::StateProviderDatabase, db::State},
    },
    primitives::SealedHeader,
};
use reth_transaction_pool::{PoolTransaction, TransactionPool};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    EVM_CHAIN_ID, SIDECHAIN_SLOT, apply_authenticated_deposits, apply_authenticated_settlements,
    apply_portal_requests,
    bmm::{
        BMM_METADATA_VERSION, BMM_SIDECAR_VERSION, PersistedCandidate,
        capture_candidate_execution_witness,
    },
    canonical_persistence::{CanonicalBlockRecord, CanonicalHead},
    reth_rehydrator::RehydrationProvider,
};

#[derive(Debug, Error)]
pub enum CandidateBuildError {
    #[error("SAFE_HALT canonical EVM parent is unavailable or inconsistent")]
    Parent,
    #[error("SAFE_HALT candidate witness cannot be authenticated: {0}")]
    Witness(String),
    #[error("SAFE_HALT authenticated parent events cannot form an exact execution plan: {0}")]
    Plan(String),
    #[error("SAFE_HALT block environment cannot be derived: {0}")]
    Environment(String),
    #[error("SAFE_HALT authenticated system execution failed: {0}")]
    SystemExecution(String),
    #[error("SAFE_HALT pinned Reth candidate execution failed: {0}")]
    Execution(String),
    #[error("SAFE_HALT ordinary transaction violates frozen policy: {0}")]
    TransactionPolicy(String),
    #[error("SAFE_HALT portal-withdrawal reconstruction failed: {0}")]
    Portal(String),
    #[error("SAFE_HALT constructed candidate failed self-validation: {0}")]
    Candidate(String),
}

/// Derives the exact system plan for the authenticated parent tip. Bundle
/// outcomes are resolved against the journal immediately before that parent
/// was connected, avoiding dependence on already-mutated terminal state.
pub fn execution_plan_for_tip(
    controller: &JournalStore,
) -> Result<ExecutionPlan, CandidateBuildError> {
    execution_plan_since(
        controller,
        Cursor {
            parent_height: 0,
            parent_hash: [0; 32],
            event_index: 0,
        },
    )
}

/// Derives every not-yet-executed system operation after the exact cursor
/// committed by the canonical EVM head, through the authenticated parent tip.
pub fn execution_plan_since(
    controller: &JournalStore,
    previous_cursor: Cursor,
) -> Result<ExecutionPlan, CandidateBuildError> {
    let journal = controller.journal();
    let tip = journal
        .core()
        .parents
        .last()
        .ok_or_else(|| CandidateBuildError::Plan("canonical parent tip is absent".into()))?;
    let zero_cursor = Cursor {
        parent_height: 0,
        parent_hash: [0; 32],
        event_index: 0,
    };
    let mut cursor_seen = previous_cursor == zero_cursor;
    let mut operations = Vec::new();
    let mut settlements = Vec::new();
    for parent in &journal.core().parents {
        let connect_index = journal
            .transitions()
            .iter()
            .rposition(|transition| {
                matches!(transition, Transition::ConnectParent { record } if record.hash == parent.hash)
            })
            .ok_or_else(|| CandidateBuildError::Plan("parent connect transition is absent".into()))?;
        let before_parent =
            Journal::rebuild(SIDECHAIN_SLOT, &journal.transitions()[..connect_index])
                .map_err(|error| CandidateBuildError::Plan(error.to_string()))?;
        for event in &parent.events {
            if !cursor_seen {
                if event.cursor == previous_cursor {
                    cursor_seen = true;
                }
                continue;
            }
            match event.tag {
                ParentEventTag::Deposit => {
                    let deposit = Deposit::decode(&event.payload)
                        .map_err(|error| CandidateBuildError::Plan(error.to_string()))?;
                    let amount = u128::from(deposit.parent_atomic_amount)
                        .checked_mul(u128::from(WEI_PER_PARENT_ATOMIC_UNIT))
                        .ok_or_else(|| {
                            CandidateBuildError::Plan("deposit amount overflow".into())
                        })?;
                    let mut amount_wei = [0_u8; 32];
                    amount_wei[16..].copy_from_slice(&amount.to_be_bytes());
                    operations.push(SystemOperation::CreditDeposit {
                        deposit_id: deposit.id(),
                        recipient: deposit.recipient,
                        amount_wei,
                    });
                }
                ParentEventTag::BundleSucceeded | ParentEventTag::BundleFailed => {
                    let decoded = decode_bundle_parent_event(event.tag, &event.payload)
                        .map_err(|error| CandidateBuildError::Plan(error.to_string()))?;
                    let m6id = match decoded {
                        DecodedBundleParentEvent::Succeeded { m6id, .. }
                        | DecodedBundleParentEvent::Failed { m6id } => m6id,
                        DecodedBundleParentEvent::Submitted { .. } => {
                            return Err(CandidateBuildError::Plan(
                                "bundle outcome decoded as submission".into(),
                            ));
                        }
                    };
                    let bundle_id = before_parent
                        .core()
                        .monetary
                        .bundle_id_by_m6id(m6id)
                        .ok_or_else(|| {
                            CandidateBuildError::Plan("M6ID is unknown or ambiguous".into())
                        })?;
                    let bundle = before_parent
                        .core()
                        .monetary
                        .bundle(&bundle_id)
                        .ok_or_else(|| {
                            CandidateBuildError::Plan("bundle record is absent".into())
                        })?;
                    if transaction_id(&bundle.bundle.raw_parent_transaction) != m6id {
                        return Err(CandidateBuildError::Plan("bundle M6ID mismatch".into()));
                    }
                    let outcome = if event.tag == ParentEventTag::BundleSucceeded {
                        BundleOutcome::Succeeded
                    } else {
                        BundleOutcome::Failed
                    };
                    let evidence = journal
                        .core()
                        .bundle_evidence
                        .get(&hex::encode(bundle_id))
                        .and_then(|record| record.terminal.as_ref())
                        .filter(|terminal| {
                            terminal.cursor == event.cursor && terminal.outcome == outcome
                        })
                        .ok_or_else(|| {
                            CandidateBuildError::Plan(
                                "authenticated terminal bundle evidence is absent".into(),
                            )
                        })?;
                    if matches!(outcome, BundleOutcome::Succeeded)
                        != evidence.successful_transaction.is_some()
                    {
                        return Err(CandidateBuildError::Plan(
                            "terminal bundle evidence has inconsistent transaction bytes".into(),
                        ));
                    }
                    let members = bundle
                        .bundle
                        .requests
                        .iter()
                        .map(|request| {
                            let amount = u128::from(request.parent_atomic_amount)
                                .checked_mul(u128::from(WEI_PER_PARENT_ATOMIC_UNIT))
                                .ok_or_else(|| {
                                    CandidateBuildError::Plan("withdrawal amount overflow".into())
                                })?;
                            let mut amount_wei = [0_u8; 32];
                            amount_wei[16..].copy_from_slice(&amount.to_be_bytes());
                            Ok(SettlementMember {
                                request_id: request.id().map_err(|error| {
                                    CandidateBuildError::Plan(error.to_string())
                                })?,
                                amount_wei,
                            })
                        })
                        .collect::<Result<Vec<_>, CandidateBuildError>>()?;
                    operations.push(SystemOperation::SettleBundle { bundle_id, outcome });
                    settlements.push(SettlementResolution {
                        bundle_id,
                        outcome,
                        members,
                    });
                }
                ParentEventTag::BundleSubmitted => {}
                ParentEventTag::BundleExpired | ParentEventTag::BundleReplaced => {
                    return Err(CandidateBuildError::Plan(
                        "unsupported parent bundle event reached a validated journal".into(),
                    ));
                }
            }
        }
    }
    if !cursor_seen {
        return Err(CandidateBuildError::Plan(
            "canonical EVM event cursor is absent from parent history".into(),
        ));
    }
    let plan = ExecutionPlan {
        batch: SystemOperationBatch {
            parent_hash: tip.hash,
            operations,
        },
        settlements,
    };
    plan.validate()
        .map_err(|error| CandidateBuildError::Plan(error.to_string()))?;
    Ok(plan)
}

/// Freezes the exact current Reth priority/nonce ordering into owned consensus
/// transactions. Later pool mutations cannot change this candidate input.
pub fn freeze_best_transactions<P>(
    pool: &P,
    maximum_transactions: usize,
) -> Vec<Recovered<TransactionSigned>>
where
    P: TransactionPool,
    P::Transaction: PoolTransaction<Consensus = TransactionSigned>,
{
    pool.best_transactions()
        .take(maximum_transactions)
        .map(|transaction| transaction.transaction.clone_into_consensus())
        .collect()
}

/// Builds one candidate with no ordinary transactions from the exact current
/// canonical EVM parent and controller tip. The returned package is not
/// eligible for bidding until `BmmStore::prepare_candidate` durably stores and
/// registers it.
pub fn build_empty_candidate<P>(
    provider: &P,
    controller: &JournalStore,
    block_environment: BlockEnvironmentConfigV1,
    execution_plan: ExecutionPlan,
    beneficiary: Address,
) -> Result<PersistedCandidate, CandidateBuildError>
where
    P: RehydrationProvider,
{
    build_candidate(
        provider,
        controller,
        block_environment,
        execution_plan,
        beneficiary,
        Vec::new(),
    )
}

/// Builds a candidate from an already-frozen transaction order. The caller is
/// responsible only for selection; this function independently validates each
/// transaction against the chain policy and executes all-or-nothing in an
/// isolated state overlay. If portal requests are emitted, execution is
/// repeated from the identical parent with the final pending-withdrawal root
/// committed into the header. Both passes must extract the identical requests.
pub fn build_candidate<P>(
    provider: &P,
    controller: &JournalStore,
    block_environment: BlockEnvironmentConfigV1,
    execution_plan: ExecutionPlan,
    beneficiary: Address,
    ordinary_transactions: Vec<Recovered<TransactionSigned>>,
) -> Result<PersistedCandidate, CandidateBuildError>
where
    P: RehydrationProvider,
{
    build_candidate_with_withdrawal_root(
        provider,
        controller,
        block_environment,
        execution_plan,
        beneficiary,
        ordinary_transactions,
        None,
    )
}

fn build_candidate_with_withdrawal_root<P>(
    provider: &P,
    controller: &JournalStore,
    block_environment: BlockEnvironmentConfigV1,
    execution_plan: ExecutionPlan,
    beneficiary: Address,
    ordinary_transactions: Vec<Recovered<TransactionSigned>>,
    committed_withdrawal_root: Option<[u8; 32]>,
) -> Result<PersistedCandidate, CandidateBuildError>
where
    P: RehydrationProvider,
{
    let parent_number = provider
        .last_block_number()
        .map_err(|_| CandidateBuildError::Parent)?;
    let parent_hash = provider
        .block_hash(parent_number)
        .map_err(|_| CandidateBuildError::Parent)?
        .ok_or(CandidateBuildError::Parent)?;
    let parent_header = provider
        .header_by_number(parent_number)
        .map_err(|_| CandidateBuildError::Parent)?
        .ok_or(CandidateBuildError::Parent)?;
    let parent = SealedHeader::new(parent_header, parent_hash);
    if parent.number() != parent_number || parent.hash() != parent_hash {
        return Err(CandidateBuildError::Parent);
    }
    let state_provider = provider
        .historical_state(parent_hash)
        .map_err(|_| CandidateBuildError::Parent)?;
    if state_provider
        .state_root(Default::default())
        .map_err(|_| CandidateBuildError::Parent)?
        != parent.state_root()
    {
        return Err(CandidateBuildError::Parent);
    }

    let parent_anchor = execution_plan.batch.parent_hash;
    let witness = capture_candidate_execution_witness(controller, parent_anchor)
        .map_err(|error| CandidateBuildError::Witness(error.to_string()))?;
    let preexisting_withdrawal_root = witness
        .pending_withdrawals_root()
        .map_err(|error| CandidateBuildError::Witness(error.to_string()))?;
    let withdrawal_root = committed_withdrawal_root.unwrap_or(preexisting_withdrawal_root);
    let active_m6id = controller
        .journal()
        .core()
        .monetary
        .active_m6id()
        .map_err(|error| CandidateBuildError::Witness(error.to_string()))?;
    let drivechain_root = DrivechainMetadataV3 {
        slot: witness.sidechain_slot,
        previous_parent_height: witness.parent_anchor_height,
        previous_parent_hash: witness.parent_anchor_hash,
        current_cursor: witness.current_cursor,
        parent_events_root: witness.parent_events_root,
        pending_withdrawals_root: withdrawal_root,
        candidate_execution_witness_root: witness
            .root()
            .map_err(|error| CandidateBuildError::Witness(error.to_string()))?,
        active_m6id,
    }
    .drivechain_root();
    let sidecar = DrivechainBlockSidecar {
        protocol_version: BMM_SIDECAR_VERSION,
        parent_anchor,
        drivechain_root,
        system_operations_root: execution_plan
            .batch
            .root()
            .map_err(|error| CandidateBuildError::Candidate(error.to_string()))?,
        withdrawal_root,
        active_m6id,
    };
    let environment = derive_block_environment(
        block_environment,
        BlockEnvironmentInputV1 {
            version: BLOCK_ENVIRONMENT_VERSION,
            authenticated_parent_hash: witness.parent_anchor_hash,
            authenticated_parent_height: witness.parent_anchor_height,
            authenticated_parent_timestamp: witness.parent_anchor_timestamp,
            previous_evm_number: parent.number(),
            previous_evm_timestamp: parent.timestamp(),
            previous_evm_gas_used: parent.gas_used(),
            previous_evm_base_fee_per_gas: parent
                .base_fee_per_gas()
                .ok_or(CandidateBuildError::Parent)?,
            beneficiary: *beneficiary.0,
            drivechain_root,
        },
    )
    .map_err(|error| CandidateBuildError::Environment(error.to_string()))?;

    let mut state = State::builder()
        .with_database(StateProviderDatabase::new(state_provider.as_ref()))
        .with_bundle_update()
        .build();
    let evm = EthEvmConfig::new(provider.chain_spec());
    let mut builder = evm
        .builder_for_next_block(
            &mut state,
            &parent,
            NextBlockEnvAttributes {
                timestamp: environment.timestamp,
                suggested_fee_recipient: Address::from(environment.beneficiary),
                prev_randao: B256::from(environment.prev_randao),
                gas_limit: environment.gas_limit,
                parent_beacon_block_root: Some(B256::from(
                    environment.non_beacon_fields.parent_beacon_block_root,
                )),
                withdrawals: Some(Default::default()),
                extra_data: Bytes::copy_from_slice(&environment.extra_data),
                slot_number: None,
            },
        )
        .map_err(|error| CandidateBuildError::Execution(error.to_string()))?;
    builder
        .apply_pre_execution_changes()
        .map_err(|error| CandidateBuildError::Execution(error.to_string()))?;
    apply_authenticated_settlements(
        builder.evm_mut().db_mut(),
        SIDECHAIN_SLOT,
        parent_anchor,
        &execution_plan,
    )
    .map_err(|error| CandidateBuildError::SystemExecution(error.to_string()))?;
    apply_authenticated_deposits(
        builder.evm_mut().db_mut(),
        SIDECHAIN_SLOT,
        parent_anchor,
        &execution_plan,
    )
    .map_err(|error| CandidateBuildError::SystemExecution(error.to_string()))?;
    for transaction in ordinary_transactions.iter().cloned() {
        let transaction_type = match transaction.tx_type() {
            TxType::Legacy if transaction.chain_id().is_none() => {
                TransactionTypeV1::LegacyUnprotected
            }
            TxType::Legacy => TransactionTypeV1::LegacyEip155,
            TxType::Eip2930 => TransactionTypeV1::AccessList,
            TxType::Eip1559 => TransactionTypeV1::DynamicFee,
            TxType::Eip4844 => TransactionTypeV1::Blob,
            TxType::Eip7702 => TransactionTypeV1::SetCode,
        };
        validate_transaction_policy(
            block_environment.chain_id,
            TransactionValidationInputV1 {
                transaction_type,
                chain_id: transaction.chain_id(),
                sender: *transaction.signer().0,
            },
        )
        .map_err(|error| CandidateBuildError::TransactionPolicy(error.to_string()))?;
        builder
            .execute_transaction(transaction)
            .map_err(|error| CandidateBuildError::Execution(error.to_string()))?;
    }
    let authenticated_logs = candidate_portal_logs(
        parent.number().saturating_add(1),
        &ordinary_transactions,
        builder.executor().receipts(),
    )?;
    let preexisting_reserved = U256::from(
        witness
            .preexisting_reserved_wei()
            .map_err(|error| CandidateBuildError::Witness(error.to_string()))?,
    );
    let extracted = apply_portal_requests(
        builder.evm_mut().db_mut(),
        &authenticated_logs,
        preexisting_reserved,
    )
    .map_err(|error| CandidateBuildError::Portal(error.to_string()))?;
    let mut final_pending_by_id = BTreeMap::new();
    for entry in witness
        .pending_withdrawals
        .iter()
        .cloned()
        .chain(extracted.iter().map(|entry| PendingWithdrawalEntry {
            request_id: entry.request_id,
            amount_wei: entry.amount_wei,
        }))
    {
        if final_pending_by_id
            .insert(entry.request_id, entry.amount_wei)
            .is_some()
        {
            return Err(CandidateBuildError::Portal(
                "duplicate final pending withdrawal".into(),
            ));
        }
    }
    let final_pending: Vec<_> = final_pending_by_id
        .into_iter()
        .map(|(request_id, amount_wei)| PendingWithdrawalEntry {
            request_id,
            amount_wei,
        })
        .collect();
    let final_withdrawal_root = pending_withdrawals_root(&final_pending)
        .map_err(|error| CandidateBuildError::Portal(error.to_string()))?;
    if committed_withdrawal_root.is_none() && final_withdrawal_root != withdrawal_root {
        return build_candidate_with_withdrawal_root(
            provider,
            controller,
            block_environment,
            execution_plan,
            beneficiary,
            ordinary_transactions,
            Some(final_withdrawal_root),
        );
    }
    if final_withdrawal_root != withdrawal_root {
        return Err(CandidateBuildError::Portal(
            "two-pass pending-withdrawal root did not converge".into(),
        ));
    }
    let outcome = builder
        .finish(state_provider.as_ref(), None)
        .map_err(|error| CandidateBuildError::Execution(error.to_string()))?;
    if calculate_receipt_root_no_memo(&outcome.execution_result.receipts)
        != outcome.block.receipts_root
    {
        return Err(CandidateBuildError::Execution(
            "candidate produced an inconsistent receipt root".into(),
        ));
    }
    let canonical_block_bytes = alloy_rlp::encode(outcome.block.sealed_block());
    let hash = outcome.block.hash().0;
    let number = outcome.block.number;
    let parent_evm_hash = if number == 1 { [0; 32] } else { parent_hash.0 };
    let package = PersistedCandidate {
        metadata_version: BMM_METADATA_VERSION,
        candidate: CandidateRecord {
            hash,
            parent_evm_hash,
            number,
            parent_anchor,
            sidecar: sidecar.clone(),
        },
        block: CanonicalBlockRecord {
            metadata_version: Some(BMM_METADATA_VERSION),
            head: CanonicalHead {
                hash,
                number,
                state_root: outcome.block.state_root.0,
                receipts_root: outcome.block.receipts_root.0,
            },
            parent_hash: parent_hash.0,
            sidecar: Some(sidecar),
        },
        execution_plan,
        execution_witness: witness,
        canonical_block_bytes_sha256: Sha256::digest(&canonical_block_bytes).into(),
        canonical_block_bytes,
    };
    package
        .validate()
        .map_err(|error| CandidateBuildError::Candidate(error.to_string()))?;
    Ok(package)
}

fn candidate_portal_logs(
    block_number: u64,
    transactions: &[Recovered<TransactionSigned>],
    receipts: &[reth_ethereum::Receipt],
) -> Result<Vec<drivechain_controller::portal::AuthenticatedPortalLog>, CandidateBuildError> {
    if receipts.len() != transactions.len() {
        return Err(CandidateBuildError::Execution(
            "transaction and receipt counts differ".into(),
        ));
    }
    let mut result = Vec::new();
    let mut global_log_index = 0_u32;
    for (transaction_index, (transaction, receipt)) in transactions.iter().zip(receipts).enumerate()
    {
        for log in receipt.logs() {
            if log.address.0 == WITHDRAWAL_PORTAL_ADDRESS
                && log.data.topics().first().map(|topic| topic.0)
                    == Some(WITHDRAWAL_REQUESTED_TOPIC)
            {
                result.push(drivechain_controller::portal::AuthenticatedPortalLog {
                    chain_id: EVM_CHAIN_ID,
                    evm_block_number: block_number,
                    transaction_index: u32::try_from(transaction_index).map_err(|_| {
                        CandidateBuildError::Execution("transaction index overflow".into())
                    })?,
                    evm_tx_hash: transaction.tx_hash().0,
                    evm_log_index: global_log_index,
                    contract_address: *log.address.0,
                    receipt_succeeded: receipt.status(),
                    topics: log.data.topics().iter().map(|topic| topic.0).collect(),
                    data: log.data.data.to_vec(),
                });
            }
            global_log_index = global_log_index.checked_add(1).ok_or_else(|| {
                CandidateBuildError::Execution("global log index overflow".into())
            })?;
        }
    }
    Ok(result)
}
