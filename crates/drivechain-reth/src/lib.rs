#![forbid(unsafe_code)]

pub mod bmm;
pub mod candidate_builder;
pub mod canonical_persistence;
pub mod canonical_tree;
pub mod daemon;
pub mod live_node;
pub mod parent_transport;
pub mod payload_service;
pub mod reth_canonical_database;
pub mod reth_rehydrator;
pub mod tree_coordinator;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
};

use drivechain_controller::portal::{
    AuthenticatedPortalLog, ExtractedWithdrawal, PortalExtractionError, WITHDRAWAL_PORTAL_ADDRESS,
    extract_portal_logs,
};
use drivechain_engine::{ExecutionPlan, WEI_PER_PARENT_ATOMIC_UNIT};
use drivechain_types::{BundleOutcome, Hash32, SystemOperation};
use reth_revm::{
    Database, DatabaseCommit, State,
    primitives::{Address, U256, keccak256},
    state::{Account, EvmState, EvmStorageSlot},
};
use thiserror::Error;

pub const EVM_CHAIN_ID: u64 = 1_337;
pub const SIDECHAIN_SLOT: u8 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppliedDeposit {
    pub deposit_id: Hash32,
    pub recipient: Address,
    pub amount_wei: U256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedSettlement {
    pub bundle_id: Hash32,
    pub outcome: BundleOutcome,
    pub members: Vec<Hash32>,
    pub consumed_wei: U256,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WithdrawalTransitionError {
    #[error("execution plan is invalid: {0}")]
    InvalidPlan(String),
    #[error("authenticated sidechain slot is not 6")]
    WrongSidechainSlot,
    #[error("execution plan parent does not match the authenticated parent")]
    WrongParent,
    #[error("portal log extraction failed: {0}")]
    PortalExtraction(#[from] PortalExtractionError),
    #[error("withdrawal amount is zero, inexact, or outside the supported native range")]
    InvalidAmount,
    #[error("withdrawal request or bundle is duplicated in one transition")]
    DuplicateTransition,
    #[error("pending-withdrawal marker is absent or differs from the authenticated amount")]
    PendingMarkerMismatch,
    #[error("portal balance is below its authenticated withdrawal reservation")]
    PortalUnderfunded,
    #[error("native amount arithmetic overflow")]
    AmountOverflow,
    #[error("state database failed: {0}")]
    Database(String),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DepositTransitionError {
    #[error("execution plan is invalid: {0}")]
    InvalidPlan(String),
    #[error("authenticated sidechain slot is not 6")]
    WrongSidechainSlot,
    #[error("execution plan parent does not match the authenticated parent")]
    WrongParent,
    #[error("the state/root slice requires exactly one CreditDeposit and no settlements")]
    UnsupportedPlanShape,
    #[error("deposit identifier is duplicated in one transition")]
    DuplicateDeposit,
    #[error("deposit amount is zero or not representable in parent atomic units")]
    InvalidAmount,
    #[error("native balance overflow")]
    BalanceOverflow,
    #[error("state database failed: {0}")]
    Database(String),
}

/// Applies the first authenticated Drivechain system-operation slice directly
/// to a Reth-owned REVM state.
///
/// This boundary accepts exactly one deposit, no settlements, and no signed
/// transaction. Reads complete before the single `DatabaseCommit`, so an error
/// leaves the state unchanged.
pub fn apply_authenticated_plan<DB>(
    state: &mut State<DB>,
    authenticated_slot: u8,
    authenticated_parent_hash: Hash32,
    plan: &ExecutionPlan,
) -> Result<AppliedDeposit, DepositTransitionError>
where
    DB: Database,
    DB::Error: Display,
{
    plan.validate()
        .map_err(|error| DepositTransitionError::InvalidPlan(error.to_string()))?;
    if authenticated_slot != SIDECHAIN_SLOT {
        return Err(DepositTransitionError::WrongSidechainSlot);
    }
    if plan.batch.parent_hash != authenticated_parent_hash {
        return Err(DepositTransitionError::WrongParent);
    }
    if !plan.settlements.is_empty() || plan.batch.operations.len() != 1 {
        return Err(DepositTransitionError::UnsupportedPlanShape);
    }
    if !matches!(
        plan.batch.operations[0],
        SystemOperation::CreditDeposit { .. }
    ) {
        return Err(DepositTransitionError::UnsupportedPlanShape);
    }
    apply_authenticated_deposits(state, authenticated_slot, authenticated_parent_hash, plan)?
        .into_iter()
        .next()
        .ok_or(DepositTransitionError::UnsupportedPlanShape)
}

/// Applies every authenticated deposit in frozen batch order after settlement
/// processing and before ordinary transactions. All IDs, amounts, and affected
/// balances are validated before the single commit, so any error leaves state
/// unchanged.
pub fn apply_authenticated_deposits<DB>(
    state: &mut State<DB>,
    authenticated_slot: u8,
    authenticated_parent_hash: Hash32,
    plan: &ExecutionPlan,
) -> Result<Vec<AppliedDeposit>, DepositTransitionError>
where
    DB: Database,
    DB::Error: Display,
{
    plan.validate()
        .map_err(|error| DepositTransitionError::InvalidPlan(error.to_string()))?;
    if authenticated_slot != SIDECHAIN_SLOT {
        return Err(DepositTransitionError::WrongSidechainSlot);
    }
    if plan.batch.parent_hash != authenticated_parent_hash {
        return Err(DepositTransitionError::WrongParent);
    }

    let mut deposit_ids = BTreeSet::new();
    let mut recipient_totals = BTreeMap::<Address, U256>::new();
    let mut applied = Vec::new();
    for operation in &plan.batch.operations {
        let SystemOperation::CreditDeposit {
            deposit_id,
            recipient,
            amount_wei,
        } = *operation
        else {
            continue;
        };
        if !deposit_ids.insert(deposit_id) {
            return Err(DepositTransitionError::DuplicateDeposit);
        }
        let amount = checked_deposit_amount(amount_wei)?;
        let recipient = Address::from(recipient);
        let total = recipient_totals.entry(recipient).or_default();
        *total = total
            .checked_add(amount)
            .ok_or(DepositTransitionError::BalanceOverflow)?;
        applied.push(AppliedDeposit {
            deposit_id,
            recipient,
            amount_wei: amount,
        });
    }

    let mut changes = EvmState::default();
    for (recipient, amount) in recipient_totals {
        let mut account = match state.basic(recipient).map_err(database_error)? {
            Some(info) => Account::from(info),
            None => Account::new_not_existing(0),
        };
        increment_balance(&mut account, amount)?;
        changes.insert(recipient, account);
    }
    state.commit(changes);
    Ok(applied)
}

/// Pre-transaction consensus phase for authenticated parent bundle outcomes.
///
/// Every referenced marker is loaded and checked before a single state commit.
/// Successful outcomes consume the exact marker and portal balance. Failed,
/// expired, and replaced outcomes deliberately leave both unchanged so the
/// controller's canonical journal can requeue them. A normal Reth block unwind
/// reverses successful consumption together with the rest of the block.
pub fn apply_authenticated_settlements<DB>(
    state: &mut State<DB>,
    authenticated_slot: u8,
    authenticated_parent_hash: Hash32,
    plan: &ExecutionPlan,
) -> Result<Vec<AppliedSettlement>, WithdrawalTransitionError>
where
    DB: Database,
    DB::Error: Display,
{
    validate_withdrawal_boundary(authenticated_slot, authenticated_parent_hash, plan)?;

    let portal = Address::from(WITHDRAWAL_PORTAL_ADDRESS);
    let mut bundles = BTreeSet::new();
    let mut members = BTreeSet::new();
    let mut successful = Vec::new();
    let mut consumed_total = U256::ZERO;
    let mut applied = Vec::with_capacity(plan.settlements.len());

    for resolution in &plan.settlements {
        if !bundles.insert(resolution.bundle_id) {
            return Err(WithdrawalTransitionError::DuplicateTransition);
        }
        let mut consumed = U256::ZERO;
        let mut applied_members = Vec::with_capacity(resolution.members.len());
        for member in &resolution.members {
            if !members.insert(member.request_id) {
                return Err(WithdrawalTransitionError::DuplicateTransition);
            }
            let amount = checked_withdrawal_amount(member.amount_wei)?;
            let key = pending_storage_key(member.request_id);
            let marker = state
                .storage(portal, key)
                .map_err(withdrawal_database_error)?;
            if marker != amount {
                return Err(WithdrawalTransitionError::PendingMarkerMismatch);
            }
            if resolution.outcome == BundleOutcome::Succeeded {
                consumed = consumed
                    .checked_add(amount)
                    .ok_or(WithdrawalTransitionError::AmountOverflow)?;
                consumed_total = consumed_total
                    .checked_add(amount)
                    .ok_or(WithdrawalTransitionError::AmountOverflow)?;
                successful.push((key, amount));
            }
            applied_members.push(member.request_id);
        }
        applied.push(AppliedSettlement {
            bundle_id: resolution.bundle_id,
            outcome: resolution.outcome,
            members: applied_members,
            consumed_wei: consumed,
        });
    }

    if successful.is_empty() {
        return Ok(applied);
    }
    let mut portal_account = match state.basic(portal).map_err(withdrawal_database_error)? {
        Some(info) => Account::from(info),
        None => return Err(WithdrawalTransitionError::PortalUnderfunded),
    };
    portal_account.info.balance = portal_account
        .info
        .balance
        .checked_sub(consumed_total)
        .ok_or(WithdrawalTransitionError::PortalUnderfunded)?;
    for (key, amount) in successful {
        portal_account
            .storage
            .insert(key, EvmStorageSlot::new_changed(amount, U256::ZERO, 0));
    }
    portal_account.mark_touch();
    let mut changes = EvmState::default();
    changes.insert(portal, portal_account);
    state.commit(changes);
    Ok(applied)
}

/// Post-transaction consensus phase for successful frozen-portal receipt logs.
///
/// Ordinary EVM execution has already transferred the requested value into the
/// portal. This phase creates one collision-resistant, consensus-native marker
/// per request. `preexisting_reserved_wei` is reconstructed from the canonical
/// controller journal after pre-transaction settlements; it prevents a block
/// from reserving more value than the portal actually holds. Forced native
/// transfers can make the portal balance larger, so the invariant is `>=`.
pub fn apply_portal_requests<DB>(
    state: &mut State<DB>,
    logs: &[AuthenticatedPortalLog],
    preexisting_reserved_wei: U256,
) -> Result<Vec<ExtractedWithdrawal>, WithdrawalTransitionError>
where
    DB: Database,
    DB::Error: Display,
{
    let extracted = extract_portal_logs(logs)?;
    let portal = Address::from(WITHDRAWAL_PORTAL_ADDRESS);
    let mut new_total = U256::ZERO;
    let mut markers = Vec::with_capacity(extracted.len());
    for withdrawal in &extracted {
        let amount = checked_withdrawal_amount(withdrawal.amount_wei)?;
        let key = pending_storage_key(withdrawal.request_id);
        if state
            .storage(portal, key)
            .map_err(withdrawal_database_error)?
            != U256::ZERO
        {
            return Err(WithdrawalTransitionError::PendingMarkerMismatch);
        }
        new_total = new_total
            .checked_add(amount)
            .ok_or(WithdrawalTransitionError::AmountOverflow)?;
        markers.push((key, amount));
    }
    let required_balance = preexisting_reserved_wei
        .checked_add(new_total)
        .ok_or(WithdrawalTransitionError::AmountOverflow)?;
    let mut portal_account = match state.basic(portal).map_err(withdrawal_database_error)? {
        Some(info) => Account::from(info),
        None if required_balance.is_zero() => return Ok(extracted),
        None => return Err(WithdrawalTransitionError::PortalUnderfunded),
    };
    if portal_account.info.balance < required_balance {
        return Err(WithdrawalTransitionError::PortalUnderfunded);
    }
    if !markers.is_empty() {
        for (key, amount) in markers {
            portal_account
                .storage
                .insert(key, EvmStorageSlot::new_changed(U256::ZERO, amount, 0));
        }
        portal_account.mark_touch();
        let mut changes = EvmState::default();
        changes.insert(portal, portal_account);
        state.commit(changes);
    }
    Ok(extracted)
}

pub fn pending_storage_key(request_id: Hash32) -> U256 {
    let mut payload = Vec::with_capacity(35 + request_id.len());
    payload.extend_from_slice(b"evmdc/portal-pending/v1\0");
    payload.extend_from_slice(&request_id);
    U256::from_be_bytes(keccak256(payload).0)
}

fn validate_withdrawal_boundary(
    authenticated_slot: u8,
    authenticated_parent_hash: Hash32,
    plan: &ExecutionPlan,
) -> Result<(), WithdrawalTransitionError> {
    plan.validate()
        .map_err(|error| WithdrawalTransitionError::InvalidPlan(error.to_string()))?;
    if authenticated_slot != SIDECHAIN_SLOT {
        return Err(WithdrawalTransitionError::WrongSidechainSlot);
    }
    if plan.batch.parent_hash != authenticated_parent_hash {
        return Err(WithdrawalTransitionError::WrongParent);
    }
    Ok(())
}

fn checked_withdrawal_amount(bytes: [u8; 32]) -> Result<U256, WithdrawalTransitionError> {
    if bytes[..16] != [0; 16] {
        return Err(WithdrawalTransitionError::InvalidAmount);
    }
    let amount = U256::from_be_bytes(bytes);
    if amount.is_zero() || amount % U256::from(WEI_PER_PARENT_ATOMIC_UNIT) != U256::ZERO {
        return Err(WithdrawalTransitionError::InvalidAmount);
    }
    Ok(amount)
}

fn checked_deposit_amount(bytes: [u8; 32]) -> Result<U256, DepositTransitionError> {
    if bytes[..16] != [0; 16] {
        return Err(DepositTransitionError::InvalidAmount);
    }
    let amount = U256::from_be_bytes(bytes);
    if amount.is_zero() || amount % U256::from(WEI_PER_PARENT_ATOMIC_UNIT) != U256::ZERO {
        return Err(DepositTransitionError::InvalidAmount);
    }
    Ok(amount)
}

fn increment_balance(account: &mut Account, amount: U256) -> Result<(), DepositTransitionError> {
    account.info.balance = account
        .info
        .balance
        .checked_add(amount)
        .ok_or(DepositTransitionError::BalanceOverflow)?;
    account.mark_touch();
    Ok(())
}

fn database_error(error: impl Display) -> DepositTransitionError {
    DepositTransitionError::Database(error.to_string())
}

fn withdrawal_database_error(error: impl Display) -> WithdrawalTransitionError {
    WithdrawalTransitionError::Database(error.to_string())
}

#[cfg(test)]
mod ethside_supersession_identity_tests {
    use super::{EVM_CHAIN_ID, SIDECHAIN_SLOT};
    use crate::bmm::{BMM_EVM_CHAIN_ID, BMM_SIDECHAIN_SLOT};
    use crate::daemon::PRODUCTION_AUTHORIZED;

    #[test]
    fn ethside_canonical_slot_and_chain_id_are_active() {
        assert_eq!(SIDECHAIN_SLOT, 6, "BIP300 slot must be EthSide canonical 6");
        assert_eq!(BMM_SIDECHAIN_SLOT, 6);
        assert_eq!(
            EVM_CHAIN_ID, 1337,
            "EVM chain id must be EthSide genesis 1337"
        );
        assert_eq!(BMM_EVM_CHAIN_ID, 1337);
        assert_ne!(SIDECHAIN_SLOT, 250);
        assert_ne!(EVM_CHAIN_ID, 325_025);
    }

    #[test]
    fn production_remains_unauthorized_without_release_gates() {
        const {
            assert!(
                !PRODUCTION_AUTHORIZED,
                "campaign must not ship production_authorized=true without gates"
            );
        }
    }

    #[test]
    fn wei_scale_matches_ethside_satoshi() {
        assert_eq!(drivechain_types::WEI_PER_PARENT_ATOMIC_UNIT, 10_000_000_000);
    }
}
