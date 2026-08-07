//! Concrete, read-only re-execution of persisted candidates against pinned Reth.
//!
//! The provider is used only to authenticate and read the exact canonical
//! parent. Every non-provider consensus input comes from the persisted block,
//! execution plan, and checksum/root-bound execution witness.

use std::{collections::BTreeMap, sync::Arc};

use alloy_consensus::{BlockHeader, Transaction as _, TxReceipt as _, TxType};
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_rlp::Decodable;
use drivechain_controller::portal::{
    AuthenticatedPortalLog, WITHDRAWAL_PORTAL_ADDRESS, WITHDRAWAL_REQUESTED_TOPIC,
};
use drivechain_engine::block_environment::{
    BLOCK_ENVIRONMENT_VERSION, BlockEnvironmentConfigV1, BlockEnvironmentInputV1,
    TransactionTypeV1, TransactionValidationInputV1, derive_block_environment,
    validate_transaction_policy,
};
use drivechain_types::{DrivechainMetadataV3, PendingWithdrawalEntry, pending_withdrawals_root};
use reth_chain_state::{ComputedTrieData, ExecutedBlock};
use reth_ethereum::{
    Block, EthPrimitives, calculate_receipt_root_no_memo,
    chainspec::ChainSpec,
    evm::{
        EthEvmConfig,
        primitives::{
            ConfigureEvm, Evm, NextBlockEnvAttributes,
            execute::{BlockBuilder, BlockExecutor},
        },
        revm::{Database, database::StateProviderDatabase, db::State},
    },
    primitives::{Block as BlockTrait, SealedHeader},
    provider::{
        BlockHashReader, BlockNumReader, ChainSpecProvider, HeaderProvider, ProviderFactory,
        ProviderResult, StateProviderBox, StateProviderFactory, StateRootProvider,
        providers::{BlockchainProvider, ProviderNodeTypes},
    },
};
use reth_execution_types::BlockExecutionOutput;
use reth_primitives_traits::BlockBody as _;
use thiserror::Error;

use crate::{
    SIDECHAIN_SLOT, apply_authenticated_deposits, apply_authenticated_settlements,
    apply_portal_requests,
    bmm::PersistedCandidate,
    live_node::{RehydratedCandidate, RethExecutedBlockRehydrator},
    pending_storage_key,
};

#[derive(Debug, Error)]
pub enum RethRehydrationError {
    #[error("SAFE_HALT candidate identity is invalid: {0}")]
    Candidate(String),
    #[error("SAFE_HALT canonical block bytes are malformed or noncanonical")]
    BlockEncoding,
    #[error("SAFE_HALT a transaction sender cannot be recovered")]
    SenderRecovery,
    #[error("SAFE_HALT canonical parent is absent")]
    MissingParent,
    #[error("SAFE_HALT candidate parent is not the exact canonical database tip")]
    NoncanonicalParent,
    #[error("SAFE_HALT canonical parent header identity differs from the candidate ancestry")]
    ParentMismatch,
    #[error("SAFE_HALT canonical parent state is unavailable")]
    MissingParentState,
    #[error("SAFE_HALT canonical parent state does not reproduce the stored header state root")]
    ParentStateMismatch,
    #[error("SAFE_HALT block environment differs from the frozen derivation: {0}")]
    Environment(String),
    #[error("SAFE_HALT ordinary transaction violates frozen policy: {0}")]
    TransactionPolicy(String),
    #[error("SAFE_HALT authenticated system execution failed: {0}")]
    SystemExecution(String),
    #[error("SAFE_HALT candidate execution witness differs from reconstructed state: {0}")]
    Witness(String),
    #[error("SAFE_HALT portal withdrawal reconstruction failed: {0}")]
    Portal(String),
    #[error("SAFE_HALT pinned Reth execution failed: {0}")]
    Execution(String),
    #[error("SAFE_HALT reconstructed block, execution output, or roots differ")]
    ReconstructedMismatch,
}

/// Production assembly point for the pinned Ethereum Reth primitives. It owns
/// no mutable provider state and can be reconstructed after every restart.
pub struct EthereumExecutedBlockRehydrator<'a, P> {
    provider: &'a P,
    block_environment: BlockEnvironmentConfigV1,
}

/// Read-only state access shared by a raw provider factory and a launched
/// Reth `BlockchainProvider`. This prevents production assembly from opening a
/// second execution database solely for deterministic rehydration.
pub trait RehydrationProvider:
    BlockNumReader
    + BlockHashReader
    + HeaderProvider<Header = alloy_consensus::Header>
    + ChainSpecProvider<ChainSpec = ChainSpec>
    + Sync
{
    fn historical_state(&self, block_hash: B256) -> ProviderResult<StateProviderBox>;
}

impl<N> RehydrationProvider for ProviderFactory<N>
where
    N: ProviderNodeTypes<Primitives = EthPrimitives, ChainSpec = ChainSpec>,
{
    fn historical_state(&self, block_hash: B256) -> ProviderResult<StateProviderBox> {
        self.history_by_block_hash(block_hash)
    }
}

impl<N> RehydrationProvider for BlockchainProvider<N>
where
    N: ProviderNodeTypes<Primitives = EthPrimitives, ChainSpec = ChainSpec>,
{
    fn historical_state(&self, block_hash: B256) -> ProviderResult<StateProviderBox> {
        StateProviderFactory::history_by_block_hash(self, block_hash)
    }
}

impl<'a, P> EthereumExecutedBlockRehydrator<'a, P> {
    pub const fn new(provider: &'a P, block_environment: BlockEnvironmentConfigV1) -> Self {
        Self {
            provider,
            block_environment,
        }
    }
}

impl<P> EthereumExecutedBlockRehydrator<'_, P>
where
    P: RehydrationProvider,
{
    pub fn rehydrate(
        &mut self,
        candidate: &PersistedCandidate,
    ) -> Result<RehydratedCandidate<EthPrimitives>, RethRehydrationError> {
        candidate
            .validate()
            .map_err(|error| RethRehydrationError::Candidate(error.to_string()))?;

        let mut input = candidate.canonical_block_bytes.as_slice();
        let decoded = Block::decode(&mut input).map_err(|_| RethRehydrationError::BlockEncoding)?;
        if !input.is_empty() || alloy_rlp::encode(&decoded) != candidate.canonical_block_bytes {
            return Err(RethRehydrationError::BlockEncoding);
        }
        let decoded = decoded
            .seal_slow()
            .try_recover()
            .map_err(|_| RethRehydrationError::SenderRecovery)?;
        if decoded.hash().0 != candidate.candidate.hash
            || decoded.number() != candidate.candidate.number
            || decoded.parent_hash().0 != candidate.block.parent_hash
            || decoded.state_root().0 != candidate.block.head.state_root
            || decoded.receipts_root().0 != candidate.block.head.receipts_root
        {
            return Err(RethRehydrationError::ReconstructedMismatch);
        }

        let parent_number = decoded
            .number()
            .checked_sub(1)
            .ok_or(RethRehydrationError::MissingParent)?;
        let parent_hash = decoded.parent_hash();
        let last_number = self
            .provider
            .last_block_number()
            .map_err(|_| RethRehydrationError::MissingParent)?;
        let last_hash = self
            .provider
            .block_hash(last_number)
            .map_err(|_| RethRehydrationError::MissingParent)?
            .ok_or(RethRehydrationError::MissingParent)?;
        if last_number != parent_number || last_hash != parent_hash {
            let canonical_candidate = self
                .provider
                .block_hash(decoded.number())
                .map_err(|_| RethRehydrationError::MissingParent)?
                == Some(decoded.hash());
            if !canonical_candidate {
                return Err(RethRehydrationError::NoncanonicalParent);
            }
        }
        if self
            .provider
            .block_number(parent_hash)
            .map_err(|_| RethRehydrationError::MissingParent)?
            != Some(parent_number)
        {
            return Err(RethRehydrationError::ParentMismatch);
        }
        let parent_header = self
            .provider
            .header_by_number(parent_number)
            .map_err(|_| RethRehydrationError::MissingParent)?
            .ok_or(RethRehydrationError::MissingParent)?;
        let parent = SealedHeader::new(parent_header, parent_hash);
        if parent.number() != parent_number || parent.hash() != parent_hash {
            return Err(RethRehydrationError::ParentMismatch);
        }
        let state_provider = self
            .provider
            .historical_state(parent_hash)
            .map_err(|_| RethRehydrationError::MissingParentState)?;
        let parent_state_root = state_provider
            .state_root(Default::default())
            .map_err(|_| RethRehydrationError::MissingParentState)?;
        if parent_state_root != parent.state_root() {
            return Err(RethRehydrationError::ParentStateMismatch);
        }

        self.validate_environment(candidate, &parent, &decoded)?;
        self.validate_transaction_policy(&decoded)?;

        let state_database = StateProviderDatabase::new(state_provider.as_ref());
        let mut state = State::builder()
            .with_database(state_database)
            .with_bundle_update()
            .build();
        let evm = EthEvmConfig::new(self.provider.chain_spec());
        let header = decoded.header();
        let mut builder = evm
            .builder_for_next_block(
                &mut state,
                &parent,
                NextBlockEnvAttributes {
                    timestamp: header.timestamp(),
                    suggested_fee_recipient: header.beneficiary(),
                    prev_randao: header.mix_hash().ok_or_else(|| {
                        RethRehydrationError::Environment("PREVRANDAO absent".into())
                    })?,
                    gas_limit: header.gas_limit(),
                    parent_beacon_block_root: header.parent_beacon_block_root(),
                    withdrawals: decoded.body().withdrawals().cloned(),
                    extra_data: Bytes::copy_from_slice(header.extra_data()),
                    slot_number: None,
                },
            )
            .map_err(|error| RethRehydrationError::Execution(error.to_string()))?;
        builder
            .apply_pre_execution_changes()
            .map_err(|error| RethRehydrationError::Execution(error.to_string()))?;

        apply_authenticated_settlements(
            builder.evm_mut().db_mut(),
            SIDECHAIN_SLOT,
            candidate.candidate.parent_anchor,
            &candidate.execution_plan,
        )
        .map_err(|error| RethRehydrationError::SystemExecution(error.to_string()))?;
        apply_authenticated_deposits(
            builder.evm_mut().db_mut(),
            SIDECHAIN_SLOT,
            candidate.candidate.parent_anchor,
            &candidate.execution_plan,
        )
        .map_err(|error| RethRehydrationError::SystemExecution(error.to_string()))?;
        self.authenticate_witness_state(builder.evm_mut().db_mut(), candidate)?;

        for transaction in decoded.clone_transactions_recovered() {
            builder
                .execute_transaction(transaction)
                .map_err(|error| RethRehydrationError::Execution(error.to_string()))?;
        }

        let authenticated_logs = portal_logs(&decoded, builder.executor().receipts())?;
        let preexisting = U256::from(
            candidate
                .execution_witness
                .preexisting_reserved_wei()
                .map_err(|error| RethRehydrationError::Witness(error.to_string()))?,
        );
        let extracted =
            apply_portal_requests(builder.evm_mut().db_mut(), &authenticated_logs, preexisting)
                .map_err(|error| RethRehydrationError::Portal(error.to_string()))?;
        self.authenticate_final_withdrawals(
            candidate,
            extracted.iter().map(|entry| PendingWithdrawalEntry {
                request_id: entry.request_id,
                amount_wei: entry.amount_wei,
            }),
        )?;

        let outcome = builder
            .finish(state_provider.as_ref(), None)
            .map_err(|error| RethRehydrationError::Execution(error.to_string()))?;
        let reconstructed_bytes = alloy_rlp::encode(outcome.block.sealed_block());
        if reconstructed_bytes != candidate.canonical_block_bytes
            || outcome.block.sealed_block().hash() != decoded.hash()
            || outcome.block.senders() != decoded.senders()
            || outcome.execution_result.gas_used != decoded.gas_used()
            || calculate_receipt_root_no_memo(&outcome.execution_result.receipts)
                != decoded.receipts_root()
        {
            return Err(RethRehydrationError::ReconstructedMismatch);
        }
        let execution_output = BlockExecutionOutput {
            result: outcome.execution_result,
            state: state.take_bundle(),
        };
        let trie_data = ComputedTrieData::without_trie_input(
            Arc::new(outcome.hashed_state.into_sorted()),
            Arc::new(outcome.trie_updates.into_sorted()),
        );
        Ok(RehydratedCandidate {
            executed: ExecutedBlock::new(
                Arc::new(outcome.block),
                Arc::new(execution_output),
                trie_data,
            ),
            portal_requests: extracted.into_iter().map(|entry| entry.request).collect(),
        })
    }
}

impl<N, P> RethExecutedBlockRehydrator<N> for EthereumExecutedBlockRehydrator<'_, P>
where
    N: ProviderNodeTypes<Primitives = EthPrimitives, ChainSpec = ChainSpec> + 'static,
    P: RehydrationProvider,
{
    type Error = RethRehydrationError;

    fn rehydrate(
        &mut self,
        candidate: &PersistedCandidate,
    ) -> Result<RehydratedCandidate<EthPrimitives>, Self::Error> {
        Self::rehydrate(self, candidate)
    }
}

impl<P> EthereumExecutedBlockRehydrator<'_, P> {
    fn validate_environment(
        &self,
        candidate: &PersistedCandidate,
        parent: &SealedHeader<alloy_consensus::Header>,
        decoded: &reth_ethereum::primitives::RecoveredBlock<Block>,
    ) -> Result<(), RethRehydrationError> {
        let sidecar = candidate
            .block
            .sidecar
            .as_ref()
            .ok_or_else(|| RethRehydrationError::Candidate("missing sidecar".into()))?;
        let expected = derive_block_environment(
            self.block_environment,
            BlockEnvironmentInputV1 {
                version: BLOCK_ENVIRONMENT_VERSION,
                authenticated_parent_hash: candidate.execution_witness.parent_anchor_hash,
                authenticated_parent_height: candidate.execution_witness.parent_anchor_height,
                authenticated_parent_timestamp: candidate.execution_witness.parent_anchor_timestamp,
                previous_evm_number: parent.number(),
                previous_evm_timestamp: parent.timestamp(),
                previous_evm_gas_used: parent.gas_used(),
                previous_evm_base_fee_per_gas: parent.base_fee_per_gas().ok_or_else(|| {
                    RethRehydrationError::Environment("parent base fee absent".into())
                })?,
                beneficiary: *decoded.beneficiary().0,
                drivechain_root: sidecar.drivechain_root,
            },
        )
        .map_err(|error| RethRehydrationError::Environment(error.to_string()))?;
        let header = decoded.header();
        if header.number() != expected.block_number
            || header.timestamp() != expected.timestamp
            || header.gas_limit() != expected.gas_limit
            || header.beneficiary().0 != expected.beneficiary
            || header.mix_hash().map(|value| value.0) != Some(expected.prev_randao)
            || header.base_fee_per_gas() != Some(expected.base_fee_per_gas)
            || header.extra_data().as_ref() != expected.extra_data
            || header.blob_gas_used() != Some(expected.non_beacon_fields.blob_gas_used)
            || header.excess_blob_gas() != Some(expected.non_beacon_fields.excess_blob_gas)
            || header.parent_beacon_block_root().map(|root| root.0)
                != Some(expected.non_beacon_fields.parent_beacon_block_root)
            || header.requests_hash().map(|root| root.0)
                != Some(expected.non_beacon_fields.execution_requests_hash)
            || decoded
                .body()
                .withdrawals()
                .is_none_or(|withdrawals| !withdrawals.is_empty())
        {
            return Err(RethRehydrationError::Environment(
                "persisted header is not the frozen block environment".into(),
            ));
        }
        Ok(())
    }

    fn validate_transaction_policy(
        &self,
        decoded: &reth_ethereum::primitives::RecoveredBlock<Block>,
    ) -> Result<(), RethRehydrationError> {
        for (transaction, sender) in decoded.body().transactions().zip(decoded.senders()) {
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
                self.block_environment.chain_id,
                TransactionValidationInputV1 {
                    transaction_type,
                    chain_id: transaction.chain_id(),
                    sender: *sender.0,
                },
            )
            .map_err(|error| RethRehydrationError::TransactionPolicy(error.to_string()))?;
        }
        Ok(())
    }

    fn authenticate_witness_state<DB: Database>(
        &self,
        state: &mut State<DB>,
        candidate: &PersistedCandidate,
    ) -> Result<(), RethRehydrationError>
    where
        DB::Error: std::fmt::Display,
    {
        let portal = Address::from(WITHDRAWAL_PORTAL_ADDRESS);
        for entry in &candidate.execution_witness.pending_withdrawals {
            let expected = U256::from_be_bytes(entry.amount_wei);
            let actual = state
                .storage(portal, pending_storage_key(entry.request_id))
                .map_err(|error| RethRehydrationError::Witness(error.to_string()))?;
            if actual != expected {
                return Err(RethRehydrationError::Witness(
                    "post-system pending marker mismatch".into(),
                ));
            }
        }
        Ok(())
    }

    fn authenticate_final_withdrawals(
        &self,
        candidate: &PersistedCandidate,
        extracted: impl IntoIterator<Item = PendingWithdrawalEntry>,
    ) -> Result<(), RethRehydrationError> {
        let mut pending = BTreeMap::new();
        for entry in candidate
            .execution_witness
            .pending_withdrawals
            .iter()
            .cloned()
            .chain(extracted)
        {
            if pending.insert(entry.request_id, entry.amount_wei).is_some() {
                return Err(RethRehydrationError::Witness(
                    "duplicate final pending withdrawal".into(),
                ));
            }
        }
        let entries: Vec<_> = pending
            .into_iter()
            .map(|(request_id, amount_wei)| PendingWithdrawalEntry {
                request_id,
                amount_wei,
            })
            .collect();
        let sidecar = candidate
            .block
            .sidecar
            .as_ref()
            .ok_or_else(|| RethRehydrationError::Candidate("missing sidecar".into()))?;
        let final_root = pending_withdrawals_root(&entries)
            .map_err(|error| RethRehydrationError::Witness(error.to_string()))?;
        if final_root != sidecar.withdrawal_root {
            return Err(RethRehydrationError::Witness(
                "final pending-withdrawal root mismatch".into(),
            ));
        }
        let metadata = DrivechainMetadataV3 {
            slot: candidate.execution_witness.sidechain_slot,
            previous_parent_height: candidate.execution_witness.parent_anchor_height,
            previous_parent_hash: candidate.execution_witness.parent_anchor_hash,
            current_cursor: candidate.execution_witness.current_cursor,
            parent_events_root: candidate.execution_witness.parent_events_root,
            pending_withdrawals_root: final_root,
            candidate_execution_witness_root: candidate
                .execution_witness
                .root()
                .map_err(|error| RethRehydrationError::Witness(error.to_string()))?,
            active_m6id: sidecar.active_m6id,
        };
        if metadata.drivechain_root() != sidecar.drivechain_root {
            return Err(RethRehydrationError::Witness(
                "candidate metadata root mismatch".into(),
            ));
        }
        Ok(())
    }
}

fn portal_logs(
    block: &reth_ethereum::primitives::RecoveredBlock<Block>,
    receipts: &[reth_ethereum::Receipt],
) -> Result<Vec<AuthenticatedPortalLog>, RethRehydrationError> {
    if receipts.len() != block.body().transaction_count() {
        return Err(RethRehydrationError::ReconstructedMismatch);
    }
    let mut result = Vec::new();
    let mut global_log_index = 0_u32;
    for (transaction_index, (transaction, receipt)) in
        block.body().transactions().zip(receipts).enumerate()
    {
        for log in receipt.logs() {
            let is_portal_candidate = log.address.0 == WITHDRAWAL_PORTAL_ADDRESS
                && log.data.topics().first().map(|topic| topic.0)
                    == Some(WITHDRAWAL_REQUESTED_TOPIC);
            if is_portal_candidate {
                result.push(AuthenticatedPortalLog {
                    chain_id: crate::EVM_CHAIN_ID,
                    evm_block_number: block.number(),
                    transaction_index: u32::try_from(transaction_index)
                        .map_err(|_| RethRehydrationError::ReconstructedMismatch)?,
                    evm_tx_hash: transaction.tx_hash().0,
                    evm_log_index: global_log_index,
                    contract_address: *log.address.0,
                    receipt_succeeded: receipt.status(),
                    topics: log.data.topics().iter().map(|topic| topic.0).collect(),
                    data: log.data.data.to_vec(),
                });
            }
            global_log_index = global_log_index
                .checked_add(1)
                .ok_or(RethRehydrationError::ReconstructedMismatch)?;
        }
    }
    Ok(result)
}
