#![forbid(unsafe_code)]

pub mod block_environment;

use drivechain_types::{
    Address20, DrivechainBlockSidecar, Hash32, SystemOperation, SystemOperationBatch,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const WITHDRAWAL_SYSTEM_CONTRACT: Address20 =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0];
pub const SYSTEM_ADDRESS: Address20 = [0xff; 20];
pub const WEI_PER_PARENT_ATOMIC_UNIT: u64 = 10_000_000_000;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CandidateBlock {
    pub hash: Hash32,
    pub parent_evm_hash: Hash32,
    pub number: u64,
    pub sidecar: DrivechainBlockSidecar,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct InclusionEdge {
    pub evm_hash: Hash32,
    pub parent_hash: Hash32,
    pub parent_height: u32,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SettlementMember {
    pub request_id: Hash32,
    pub amount_wei: [u8; 32],
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SettlementResolution {
    pub bundle_id: Hash32,
    pub outcome: drivechain_types::BundleOutcome,
    pub members: Vec<SettlementMember>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub batch: SystemOperationBatch,
    pub settlements: Vec<SettlementResolution>,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ForkChoice {
    candidates: BTreeMap<Hash32, CandidateBlock>,
    inclusions: Vec<InclusionEdge>,
    canonical_head: Option<Hash32>,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct SystemState {
    balances_wei: BTreeMap<Address20, u128>,
    applied_deposits: BTreeSet<Hash32>,
    settled_bundles: BTreeSet<Hash32>,
    pending_withdrawals: BTreeMap<Hash32, u128>,
    portal_balance_wei: u128,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EngineError {
    #[error("candidate data is unavailable")]
    MissingCandidate,
    #[error("candidate does not extend canonical EVM head")]
    NonExtendingCandidate,
    #[error("parent inclusion edges are not monotonic")]
    InvalidParentEdge,
    #[error("deposit was already applied")]
    DuplicateDeposit,
    #[error("bundle outcome was already applied")]
    DuplicateBundle,
    #[error("native amount overflow")]
    AmountOverflow,
    #[error("sidecar or system operation commitment mismatch")]
    RootMismatch,
    #[error("reserved semantic system sender cannot sign a public transaction")]
    ReservedSender,
    #[error("settlement resolution does not match the committed system batch")]
    SettlementMismatch,
    #[error("settlement contains no withdrawal members")]
    EmptySettlement,
    #[error("settlement contains a duplicate withdrawal member")]
    DuplicateWithdrawal,
    #[error("settlement references an unknown withdrawal")]
    UnknownWithdrawal,
}

impl ExecutionPlan {
    /// Validates the non-committed execution detail that resolves compact
    /// settlement operations into exact escrow changes. The Reth backend must
    /// additionally compare every member with its canonical pending-withdrawal
    /// index, whose root is committed by the block sidecar.
    pub fn validate(&self) -> Result<(), EngineError> {
        let committed: Vec<_> = self
            .batch
            .operations
            .iter()
            .filter_map(|operation| match operation {
                SystemOperation::SettleBundle { bundle_id, outcome } => {
                    Some((*bundle_id, *outcome))
                }
                SystemOperation::CreditDeposit { .. } => None,
            })
            .collect();
        if committed.len() != self.settlements.len() {
            return Err(EngineError::SettlementMismatch);
        }
        for ((bundle_id, outcome), resolution) in committed.into_iter().zip(&self.settlements) {
            if resolution.bundle_id != bundle_id || resolution.outcome != outcome {
                return Err(EngineError::SettlementMismatch);
            }
            if resolution.members.is_empty() {
                return Err(EngineError::EmptySettlement);
            }
            let mut seen = BTreeSet::new();
            let mut total = 0_u128;
            for member in &resolution.members {
                if !seen.insert(member.request_id) {
                    return Err(EngineError::DuplicateWithdrawal);
                }
                let amount = u256_to_u128(member.amount_wei)?;
                if amount == 0 {
                    return Err(EngineError::AmountOverflow);
                }
                total = total
                    .checked_add(amount)
                    .ok_or(EngineError::AmountOverflow)?;
            }
        }
        Ok(())
    }
}

/// Boundary implemented by the pinned Reth SDK node. Drivechain consensus
/// never reaches into Reth databases or imports parent wallet authority.
pub trait ExecutionBackend {
    fn build_candidate(
        &mut self,
        parent_evm_hash: Hash32,
        sidecar: DrivechainBlockSidecar,
        plan: &ExecutionPlan,
    ) -> Result<CandidateBlock, EngineError>;
    fn validate_candidate(
        &self,
        candidate: &CandidateBlock,
        plan: &ExecutionPlan,
    ) -> Result<(), EngineError>;
    fn canonicalize(&mut self, candidate_hash: Hash32) -> Result<(), EngineError>;
    fn unwind_to(&mut self, candidate_hash: Hash32) -> Result<(), EngineError>;
    fn replay(
        &mut self,
        candidate: &CandidateBlock,
        plan: &ExecutionPlan,
    ) -> Result<(), EngineError>;
    fn status(&self) -> ExecutionStatus;
    fn sidecar(&self, candidate_hash: Hash32) -> Option<DrivechainBlockSidecar>;
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ExecutionStatus {
    pub canonical_head: Option<Hash32>,
    pub synchronized: bool,
    pub halted: bool,
}

/// Deterministic lightweight backend used to exercise the full controller
/// boundary before a pinned Reth SDK backend is built.
#[derive(Clone, Debug, Default)]
pub struct MockExecutionBackend {
    candidates: BTreeMap<Hash32, CandidateBlock>,
    plans: BTreeMap<Hash32, ExecutionPlan>,
    canonical_head: Option<Hash32>,
    next_number: u64,
    halted: bool,
}

impl ExecutionBackend for MockExecutionBackend {
    fn build_candidate(
        &mut self,
        parent_evm_hash: Hash32,
        sidecar: DrivechainBlockSidecar,
        plan: &ExecutionPlan,
    ) -> Result<CandidateBlock, EngineError> {
        plan.validate()?;
        if plan.batch.root().map_err(|_| EngineError::RootMismatch)?
            != sidecar.system_operations_root
        {
            return Err(EngineError::RootMismatch);
        }
        self.next_number = self
            .next_number
            .checked_add(1)
            .ok_or(EngineError::AmountOverflow)?;
        let mut hash = sidecar.id().map_err(|_| EngineError::RootMismatch)?;
        for (target, source) in hash
            .iter_mut()
            .zip(self.next_number.to_be_bytes().iter().cycle())
        {
            *target ^= *source;
        }
        let candidate = CandidateBlock {
            hash,
            parent_evm_hash,
            number: self.next_number,
            sidecar,
        };
        self.candidates.insert(hash, candidate.clone());
        self.plans.insert(hash, plan.clone());
        Ok(candidate)
    }
    fn validate_candidate(
        &self,
        candidate: &CandidateBlock,
        plan: &ExecutionPlan,
    ) -> Result<(), EngineError> {
        plan.validate()?;
        if candidate.sidecar.system_operations_root
            != plan.batch.root().map_err(|_| EngineError::RootMismatch)?
        {
            return Err(EngineError::RootMismatch);
        }
        if self.candidates.get(&candidate.hash) != Some(candidate) {
            return Err(EngineError::MissingCandidate);
        }
        Ok(())
    }
    fn canonicalize(&mut self, candidate_hash: Hash32) -> Result<(), EngineError> {
        let candidate = self
            .candidates
            .get(&candidate_hash)
            .ok_or(EngineError::MissingCandidate)?;
        if self.canonical_head.is_some() && self.canonical_head != Some(candidate.parent_evm_hash) {
            return Err(EngineError::NonExtendingCandidate);
        }
        self.canonical_head = Some(candidate_hash);
        Ok(())
    }
    fn unwind_to(&mut self, candidate_hash: Hash32) -> Result<(), EngineError> {
        if candidate_hash != [0; 32] && !self.candidates.contains_key(&candidate_hash) {
            return Err(EngineError::MissingCandidate);
        }
        self.canonical_head = (candidate_hash != [0; 32]).then_some(candidate_hash);
        Ok(())
    }
    fn replay(
        &mut self,
        candidate: &CandidateBlock,
        plan: &ExecutionPlan,
    ) -> Result<(), EngineError> {
        plan.validate()?;
        if candidate.sidecar.system_operations_root
            != plan.batch.root().map_err(|_| EngineError::RootMismatch)?
        {
            return Err(EngineError::RootMismatch);
        }
        self.candidates.insert(candidate.hash, candidate.clone());
        self.plans.insert(candidate.hash, plan.clone());
        Ok(())
    }
    fn status(&self) -> ExecutionStatus {
        ExecutionStatus {
            canonical_head: self.canonical_head,
            synchronized: !self.halted,
            halted: self.halted,
        }
    }
    fn sidecar(&self, candidate_hash: Hash32) -> Option<DrivechainBlockSidecar> {
        self.candidates
            .get(&candidate_hash)
            .map(|c| c.sidecar.clone())
    }
}

impl SystemState {
    pub fn validate_public_sender(sender: Address20) -> Result<(), EngineError> {
        if sender == SYSTEM_ADDRESS {
            Err(EngineError::ReservedSender)
        } else {
            Ok(())
        }
    }
    pub fn record_withdrawal(
        &mut self,
        request_id: Hash32,
        amount_wei: [u8; 32],
    ) -> Result<(), EngineError> {
        let amount = u256_to_u128(amount_wei)?;
        if amount == 0 || self.pending_withdrawals.contains_key(&request_id) {
            return Err(EngineError::DuplicateWithdrawal);
        }
        self.portal_balance_wei = self
            .portal_balance_wei
            .checked_add(amount)
            .ok_or(EngineError::AmountOverflow)?;
        self.pending_withdrawals.insert(request_id, amount);
        Ok(())
    }

    pub fn apply_plan(
        &mut self,
        sidecar: &DrivechainBlockSidecar,
        plan: &ExecutionPlan,
    ) -> Result<(), EngineError> {
        plan.validate()?;
        if plan.batch.root().map_err(|_| EngineError::RootMismatch)?
            != sidecar.system_operations_root
        {
            return Err(EngineError::RootMismatch);
        }
        let mut next = self.clone();
        let mut settlements = plan.settlements.iter();
        for operation in &plan.batch.operations {
            let result = match operation {
                SystemOperation::CreditDeposit {
                    deposit_id,
                    recipient,
                    amount_wei,
                } => {
                    if !next.applied_deposits.insert(*deposit_id) {
                        Err(EngineError::DuplicateDeposit)
                    } else if amount_wei[..16] != [0; 16] {
                        Err(EngineError::AmountOverflow)
                    } else {
                        let amount = u128::from_be_bytes(
                            amount_wei[16..]
                                .try_into()
                                .map_err(|_| EngineError::AmountOverflow)?,
                        );
                        let balance = next.balances_wei.entry(*recipient).or_default();
                        *balance = balance
                            .checked_add(amount)
                            .ok_or(EngineError::AmountOverflow)?;
                        Ok(())
                    }
                }
                SystemOperation::SettleBundle { bundle_id, outcome } => {
                    let resolution = settlements.next().ok_or(EngineError::SettlementMismatch)?;
                    if resolution.bundle_id != *bundle_id || resolution.outcome != *outcome {
                        Err(EngineError::SettlementMismatch)
                    } else if !next.settled_bundles.insert(*bundle_id) {
                        Err(EngineError::DuplicateBundle)
                    } else {
                        let mut amount = 0_u128;
                        for member in &resolution.members {
                            let expected = u256_to_u128(member.amount_wei)?;
                            if next.pending_withdrawals.get(&member.request_id).copied()
                                != Some(expected)
                            {
                                return Err(EngineError::UnknownWithdrawal);
                            }
                            amount = amount
                                .checked_add(expected)
                                .ok_or(EngineError::AmountOverflow)?;
                        }
                        if *outcome == drivechain_types::BundleOutcome::Succeeded {
                            next.portal_balance_wei = next
                                .portal_balance_wei
                                .checked_sub(amount)
                                .ok_or(EngineError::AmountOverflow)?;
                            for member in &resolution.members {
                                next.pending_withdrawals.remove(&member.request_id);
                            }
                        }
                        Ok(())
                    }
                }
            };
            result?;
        }
        *self = next;
        Ok(())
    }
    pub fn balance_wei(&self, address: Address20) -> u128 {
        self.balances_wei.get(&address).copied().unwrap_or_default()
    }
    pub fn portal_balance_wei(&self) -> u128 {
        self.portal_balance_wei
    }
    pub fn pending_withdrawal(&self, request_id: Hash32) -> Option<u128> {
        self.pending_withdrawals.get(&request_id).copied()
    }
}

fn u256_to_u128(value: [u8; 32]) -> Result<u128, EngineError> {
    if value[..16] != [0; 16] {
        return Err(EngineError::AmountOverflow);
    }
    Ok(u128::from_be_bytes(
        value[16..]
            .try_into()
            .map_err(|_| EngineError::AmountOverflow)?,
    ))
}

impl ForkChoice {
    pub fn add_candidate(&mut self, candidate: CandidateBlock) {
        self.candidates.insert(candidate.hash, candidate);
    }
    pub fn accept_bmm(
        &mut self,
        parent_hash: Hash32,
        parent_height: u32,
        commitment: Hash32,
    ) -> Result<InclusionEdge, EngineError> {
        let candidate = self
            .candidates
            .get(&commitment)
            .ok_or(EngineError::MissingCandidate)?;
        if let Some(head) = self.canonical_head
            && candidate.parent_evm_hash != head
        {
            return Err(EngineError::NonExtendingCandidate);
        }
        if self
            .inclusions
            .last()
            .is_some_and(|edge| edge.parent_height >= parent_height)
        {
            return Err(EngineError::InvalidParentEdge);
        }
        let edge = InclusionEdge {
            evm_hash: commitment,
            parent_hash,
            parent_height,
        };
        self.inclusions.push(edge);
        self.canonical_head = Some(commitment);
        Ok(edge)
    }
    pub fn disconnect_parent(
        &mut self,
        parent_hash: Hash32,
    ) -> Result<Option<Hash32>, EngineError> {
        if self.inclusions.last().map(|e| e.parent_hash) != Some(parent_hash) {
            return Err(EngineError::InvalidParentEdge);
        }
        self.inclusions.pop();
        self.canonical_head = self.inclusions.last().map(|edge| edge.evm_hash);
        Ok(self.canonical_head)
    }
    pub fn head(&self) -> Option<Hash32> {
        self.canonical_head
    }
}

pub fn parent_atomic_to_wei(amount: u64) -> Result<[u8; 32], EngineError> {
    let value = (amount as u128)
        .checked_mul(WEI_PER_PARENT_ATOMIC_UNIT as u128)
        .ok_or(EngineError::AmountOverflow)?;
    let mut result = [0; 32];
    result[16..].copy_from_slice(&value.to_be_bytes());
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use drivechain_types::BundleOutcome;

    fn plan(batch: SystemOperationBatch) -> ExecutionPlan {
        ExecutionPlan {
            batch,
            settlements: Vec::new(),
        }
    }
    fn sidecar(root: Hash32) -> DrivechainBlockSidecar {
        DrivechainBlockSidecar {
            protocol_version: 2,
            parent_anchor: [1; 32],
            drivechain_root: [2; 32],
            system_operations_root: root,
            withdrawal_root: [3; 32],
            active_m6id: None,
        }
    }
    #[test]
    fn privileged_deposit_cannot_be_replayed() {
        let batch = SystemOperationBatch {
            parent_hash: [1; 32],
            operations: vec![SystemOperation::CreditDeposit {
                deposit_id: [4; 32],
                recipient: [5; 20],
                amount_wei: parent_atomic_to_wei(7).unwrap(),
            }],
        };
        let mut state = SystemState::default();
        state
            .apply_plan(&sidecar(batch.root().unwrap()), &plan(batch.clone()))
            .unwrap();
        assert_eq!(state.balance_wei([5; 20]), 70_000_000_000);
        assert_eq!(
            state.apply_plan(&sidecar(batch.root().unwrap()), &plan(batch.clone())),
            Err(EngineError::DuplicateDeposit)
        );
    }
    #[test]
    fn bmm_requires_available_data_and_unwinds() {
        let mut fork = ForkChoice::default();
        fork.add_candidate(CandidateBlock {
            hash: [1; 32],
            parent_evm_hash: [0; 32],
            number: 1,
            sidecar: sidecar([0; 32]),
        });
        fork.accept_bmm([9; 32], 10, [1; 32]).unwrap();
        assert_eq!(
            fork.accept_bmm([8; 32], 11, [7; 32]),
            Err(EngineError::MissingCandidate)
        );
        assert_eq!(fork.disconnect_parent([9; 32]).unwrap(), None);
    }
    #[test]
    fn semantic_sender_is_not_public() {
        assert_eq!(
            SystemState::validate_public_sender(SYSTEM_ADDRESS),
            Err(EngineError::ReservedSender)
        );
    }

    #[test]
    fn failed_batch_is_atomic() {
        let duplicate = SystemOperation::CreditDeposit {
            deposit_id: [4; 32],
            recipient: [5; 20],
            amount_wei: parent_atomic_to_wei(7).unwrap(),
        };
        let batch = SystemOperationBatch {
            parent_hash: [1; 32],
            operations: vec![duplicate.clone(), duplicate],
        };
        let mut state = SystemState::default();
        assert_eq!(
            state.apply_plan(&sidecar(batch.root().unwrap()), &plan(batch.clone())),
            Err(EngineError::DuplicateDeposit)
        );
        assert_eq!(state.balance_wei([5; 20]), 0);
    }

    #[test]
    fn settlement_resolution_is_exact_and_success_burns_escrow() {
        let request_id = [6; 32];
        let amount_wei = parent_atomic_to_wei(20).unwrap();
        let batch = SystemOperationBatch {
            parent_hash: [1; 32],
            operations: vec![SystemOperation::SettleBundle {
                bundle_id: [7; 32],
                outcome: BundleOutcome::Succeeded,
            }],
        };
        let plan = ExecutionPlan {
            batch: batch.clone(),
            settlements: vec![SettlementResolution {
                bundle_id: [7; 32],
                outcome: BundleOutcome::Succeeded,
                members: vec![SettlementMember {
                    request_id,
                    amount_wei,
                }],
            }],
        };
        let mut state = SystemState::default();
        state.record_withdrawal(request_id, amount_wei).unwrap();
        state
            .apply_plan(&sidecar(batch.root().unwrap()), &plan)
            .unwrap();
        assert_eq!(state.portal_balance_wei(), 0);
        assert_eq!(state.pending_withdrawal(request_id), None);
    }

    #[test]
    fn failed_settlement_requeues_by_retaining_escrow() {
        let request_id = [6; 32];
        let amount_wei = parent_atomic_to_wei(20).unwrap();
        let batch = SystemOperationBatch {
            parent_hash: [1; 32],
            operations: vec![SystemOperation::SettleBundle {
                bundle_id: [7; 32],
                outcome: BundleOutcome::Failed,
            }],
        };
        let plan = ExecutionPlan {
            batch: batch.clone(),
            settlements: vec![SettlementResolution {
                bundle_id: [7; 32],
                outcome: BundleOutcome::Failed,
                members: vec![SettlementMember {
                    request_id,
                    amount_wei,
                }],
            }],
        };
        let mut state = SystemState::default();
        state.record_withdrawal(request_id, amount_wei).unwrap();
        state
            .apply_plan(&sidecar(batch.root().unwrap()), &plan)
            .unwrap();
        assert_eq!(state.portal_balance_wei(), 200_000_000_000);
        assert_eq!(state.pending_withdrawal(request_id), Some(200_000_000_000));
    }

    #[test]
    fn settlement_cannot_burn_a_different_amount() {
        let request_id = [6; 32];
        let amount_wei = parent_atomic_to_wei(20).unwrap();
        let wrong_amount = parent_atomic_to_wei(19).unwrap();
        let batch = SystemOperationBatch {
            parent_hash: [1; 32],
            operations: vec![SystemOperation::SettleBundle {
                bundle_id: [7; 32],
                outcome: BundleOutcome::Succeeded,
            }],
        };
        let plan = ExecutionPlan {
            batch: batch.clone(),
            settlements: vec![SettlementResolution {
                bundle_id: [7; 32],
                outcome: BundleOutcome::Succeeded,
                members: vec![SettlementMember {
                    request_id,
                    amount_wei: wrong_amount,
                }],
            }],
        };
        let mut state = SystemState::default();
        state.record_withdrawal(request_id, amount_wei).unwrap();
        assert_eq!(
            state.apply_plan(&sidecar(batch.root().unwrap()), &plan),
            Err(EngineError::UnknownWithdrawal)
        );
        assert_eq!(state.portal_balance_wei(), 200_000_000_000);
    }

    #[test]
    fn competing_non_descendant_candidate_is_rejected() {
        let mut fork = ForkChoice::default();
        fork.add_candidate(CandidateBlock {
            hash: [1; 32],
            parent_evm_hash: [0; 32],
            number: 1,
            sidecar: sidecar([0; 32]),
        });
        fork.accept_bmm([9; 32], 10, [1; 32]).unwrap();
        fork.add_candidate(CandidateBlock {
            hash: [2; 32],
            parent_evm_hash: [8; 32],
            number: 2,
            sidecar: sidecar([0; 32]),
        });
        assert_eq!(
            fork.accept_bmm([7; 32], 11, [2; 32]),
            Err(EngineError::NonExtendingCandidate)
        );
    }
}
