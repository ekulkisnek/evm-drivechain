use std::collections::{BTreeMap, BTreeSet};

use crate::{
    m6::transaction_id,
    withdrawal_network_policy::{
        SelectedWithdrawalBundle, WithdrawalNetworkPolicyError, construct_network_bundle,
        select_next_bundle, validate_exact_network_bundle, validate_network_request,
    },
};
use drivechain_types::{
    BundleOutcome, Hash32, PendingWithdrawalEntry, SupplySnapshot, WEI_PER_PARENT_ATOMIC_UNIT,
    WithdrawalBundle, WithdrawalRequest,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum RequestState {
    Requested,
    Bundled { bundle_id: Hash32 },
    Succeeded { bundle_id: Hash32 },
    Requeued,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct RequestRecord {
    pub request: WithdrawalRequest,
    pub state: RequestState,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BundleRecord {
    pub bundle: WithdrawalBundle,
    pub outcome: Option<BundleOutcome>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct MonetaryState {
    deposits: BTreeMap<String, u64>,
    requests: BTreeMap<String, RequestRecord>,
    bundles: BTreeMap<String, BundleRecord>,
    successful_withdrawals: u64,
    parent_fees: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum MonetaryError {
    #[error("duplicate deposit")]
    DuplicateDeposit,
    #[error("duplicate withdrawal request")]
    DuplicateRequest,
    #[error("unknown withdrawal request")]
    UnknownRequest,
    #[error("request is not eligible for bundling")]
    RequestNotEligible,
    #[error("duplicate bundle")]
    DuplicateBundle,
    #[error("unknown bundle")]
    UnknownBundle,
    #[error("bundle already has a terminal outcome")]
    TerminalBundle,
    #[error("invalid canonical encoding")]
    Encoding,
    #[error("withdrawal network policy violation: {0}")]
    WithdrawalNetworkPolicy(#[from] WithdrawalNetworkPolicyError),
    #[error("bundle is not the deterministic next FIFO prefix")]
    BundleSelectionMismatch,
    #[error("another nonterminal M6 bundle already exists")]
    ActiveBundleExists,
    #[error("monetary state contains multiple nonterminal M6 bundles")]
    MultipleActiveBundles,
    #[error("withdrawal reservation invariant violated")]
    ReservationInvariant,
    #[error("accounting overflow or underflow")]
    Arithmetic,
    #[error("supply invariant violated")]
    SupplyInvariant,
}

impl MonetaryState {
    pub fn bundle(&self, id: &Hash32) -> Option<&BundleRecord> {
        self.bundles.get(&key(id))
    }

    pub fn request(&self, id: &Hash32) -> Option<&RequestRecord> {
        self.requests.get(&key(id))
    }

    pub fn bundle_id_for_request(&self, request_id: Hash32) -> Option<Hash32> {
        match self.requests.get(&key(&request_id))?.state {
            RequestState::Bundled { bundle_id } | RequestState::Succeeded { bundle_id } => {
                Some(bundle_id)
            }
            RequestState::Requested => None,
            RequestState::Requeued => self
                .bundles
                .values()
                .filter(|record| {
                    record
                        .bundle
                        .requests
                        .iter()
                        .any(|request| request.id().ok() == Some(request_id))
                })
                .max_by_key(|record| record.bundle.sequence)
                .and_then(|record| record.bundle.id().ok()),
        }
    }

    pub fn bundle_id_by_m6id(&self, m6id: Hash32) -> Option<Hash32> {
        let mut matching = self
            .bundles
            .values()
            .filter(|record| {
                record.outcome.is_none()
                    && transaction_id(&record.bundle.raw_parent_transaction) == m6id
            })
            .filter_map(|record| record.bundle.id().ok());
        let only = matching.next()?;
        matching.next().is_none().then_some(only)
    }

    /// Returns the exact sole nonterminal M6 transaction identifier.
    /// Multiple active bundles are a consensus-invalid state and fail closed.
    pub fn active_m6id(&self) -> Result<Option<Hash32>, MonetaryError> {
        let mut active = self
            .bundles
            .values()
            .filter(|record| record.outcome.is_none());
        let Some(record) = active.next() else {
            return Ok(None);
        };
        if active.next().is_some() {
            return Err(MonetaryError::MultipleActiveBundles);
        }
        validate_exact_network_bundle(&record.bundle)?;
        Ok(Some(transaction_id(&record.bundle.raw_parent_transaction)))
    }

    pub fn credit_deposit(&mut self, id: Hash32, amount: u64) -> Result<(), MonetaryError> {
        if amount == 0 || self.deposits.contains_key(&key(&id)) {
            return Err(MonetaryError::DuplicateDeposit);
        }
        let mut next = self.clone();
        next.deposits.insert(key(&id), amount);
        next.verify()?;
        *self = next;
        Ok(())
    }

    pub fn rollback_deposit(&mut self, id: Hash32) -> Result<(), MonetaryError> {
        let mut next = self.clone();
        next.deposits
            .remove(&key(&id))
            .ok_or(MonetaryError::DuplicateDeposit)?;
        next.verify()?;
        *self = next;
        Ok(())
    }

    pub fn request_withdrawal(
        &mut self,
        request: WithdrawalRequest,
    ) -> Result<Hash32, MonetaryError> {
        validate_network_request(&request)?;
        let id = request.id().map_err(|_| MonetaryError::Encoding)?;
        let request_key = key(&id);
        if self.requests.contains_key(&request_key) {
            return Err(MonetaryError::DuplicateRequest);
        }
        let mut next = self.clone();
        next.requests.insert(
            request_key,
            RequestRecord {
                request,
                state: RequestState::Requested,
            },
        );
        next.verify()?;
        *self = next;
        Ok(id)
    }

    pub fn add_bundle(
        &mut self,
        bundle: WithdrawalBundle,
        authenticated_ctip_parent_atomic: u64,
    ) -> Result<Hash32, MonetaryError> {
        validate_exact_network_bundle(&bundle)?;
        if self.active_m6id()?.is_some() {
            return Err(MonetaryError::ActiveBundleExists);
        }
        let id = bundle.id().map_err(|_| MonetaryError::Encoding)?;
        let bundle_key = key(&id);
        if self.bundles.contains_key(&bundle_key) {
            return Err(MonetaryError::DuplicateBundle);
        }
        let selected = self
            .select_next_bundle(authenticated_ctip_parent_atomic)?
            .ok_or(MonetaryError::BundleSelectionMismatch)?;
        if selected.bundle != bundle {
            return Err(MonetaryError::BundleSelectionMismatch);
        }
        let mut next = self.clone();
        let mut ids = BTreeSet::new();
        for request in &bundle.requests {
            let request_id = request.id().map_err(|_| MonetaryError::Encoding)?;
            if !ids.insert(request_id) {
                return Err(MonetaryError::DuplicateRequest);
            }
            let record = next
                .requests
                .get(&key(&request_id))
                .ok_or(MonetaryError::UnknownRequest)?;
            if !matches!(
                record.state,
                RequestState::Requested | RequestState::Requeued
            ) {
                return Err(MonetaryError::RequestNotEligible);
            }
        }
        for request_id in ids {
            next.requests
                .get_mut(&key(&request_id))
                .expect("checked")
                .state = RequestState::Bundled { bundle_id: id };
        }
        next.bundles.insert(
            bundle_key,
            BundleRecord {
                bundle,
                outcome: None,
            },
        );
        next.verify()?;
        *self = next;
        Ok(id)
    }

    pub fn settle_bundle(
        &mut self,
        id: Hash32,
        outcome: BundleOutcome,
    ) -> Result<(), MonetaryError> {
        let bundle = self
            .bundles
            .get(&key(&id))
            .ok_or(MonetaryError::UnknownBundle)?
            .bundle
            .clone();
        validate_exact_network_bundle(&bundle)?;
        let mut next = self.clone();
        let record = next
            .bundles
            .get_mut(&key(&id))
            .expect("bundle cloned from current state");
        if record.outcome.is_some() {
            return Err(MonetaryError::TerminalBundle);
        }
        if outcome == BundleOutcome::Replaced {
            return Err(MonetaryError::RequestNotEligible);
        }
        let request_ids: Vec<_> = record
            .bundle
            .requests
            .iter()
            .map(|r| r.id().map_err(|_| MonetaryError::Encoding))
            .collect::<Result<_, _>>()?;
        match outcome {
            BundleOutcome::Succeeded => {
                let gross = record
                    .bundle
                    .requests
                    .iter()
                    .try_fold(0_u64, |sum, r| sum.checked_add(r.parent_atomic_amount))
                    .ok_or(MonetaryError::Arithmetic)?;
                let payout = gross
                    .checked_sub(record.bundle.parent_fee)
                    .ok_or(MonetaryError::Arithmetic)?;
                next.successful_withdrawals = next
                    .successful_withdrawals
                    .checked_add(payout)
                    .ok_or(MonetaryError::Arithmetic)?;
                next.parent_fees = next
                    .parent_fees
                    .checked_add(record.bundle.parent_fee)
                    .ok_or(MonetaryError::Arithmetic)?;
                for request_id in request_ids {
                    next.requests
                        .get_mut(&key(&request_id))
                        .expect("bundle member")
                        .state = RequestState::Succeeded { bundle_id: id };
                }
            }
            BundleOutcome::Failed | BundleOutcome::Expired => {
                for request_id in request_ids {
                    next.requests
                        .get_mut(&key(&request_id))
                        .expect("bundle member")
                        .state = RequestState::Requeued;
                }
            }
            BundleOutcome::Replaced => unreachable!(),
        }
        record.outcome = Some(outcome);
        next.verify()?;
        *self = next;
        Ok(())
    }

    pub fn replace_bundle(
        &mut self,
        old_id: Hash32,
        successor: WithdrawalBundle,
    ) -> Result<Hash32, MonetaryError> {
        validate_exact_network_bundle(&successor)?;
        let old = self
            .bundles
            .get(&key(&old_id))
            .ok_or(MonetaryError::UnknownBundle)?;
        if old.outcome.is_some() {
            return Err(MonetaryError::TerminalBundle);
        }
        let old_ids: Vec<_> = old
            .bundle
            .requests
            .iter()
            .map(|r| r.id().map_err(|_| MonetaryError::Encoding))
            .collect::<Result<_, _>>()?;
        let new_ids: Vec<_> = successor
            .requests
            .iter()
            .map(|r| r.id().map_err(|_| MonetaryError::Encoding))
            .collect::<Result<_, _>>()?;
        if old_ids != new_ids {
            return Err(MonetaryError::RequestNotEligible);
        }
        let expected_sequence = self.next_bundle_sequence()?;
        let expected = construct_network_bundle(expected_sequence, old.bundle.requests.clone())?;
        if successor != expected.bundle {
            return Err(MonetaryError::BundleSelectionMismatch);
        }
        let successor_id = successor.id().map_err(|_| MonetaryError::Encoding)?;
        if successor_id == old_id || self.bundles.contains_key(&key(&successor_id)) {
            return Err(MonetaryError::DuplicateBundle);
        }
        let mut next = self.clone();
        next.bundles
            .get_mut(&key(&old_id))
            .expect("checked")
            .outcome = Some(BundleOutcome::Replaced);
        for request_id in old_ids {
            next.requests
                .get_mut(&key(&request_id))
                .expect("bundle member")
                .state = RequestState::Bundled {
                bundle_id: successor_id,
            };
        }
        next.bundles.insert(
            key(&successor_id),
            BundleRecord {
                bundle: successor,
                outcome: None,
            },
        );
        next.verify()?;
        *self = next;
        Ok(successor_id)
    }

    pub fn snapshot(&self) -> SupplySnapshot {
        let deposits = self.deposits.values().copied().sum();
        let pending = self
            .requests
            .values()
            .filter(|r| !matches!(r.state, RequestState::Succeeded { .. }))
            .map(|r| r.request.parent_atomic_amount)
            .sum();
        let liabilities = self
            .successful_withdrawals
            .saturating_add(self.parent_fees)
            .saturating_add(pending);
        SupplySnapshot {
            deposits,
            successful_withdrawals: self.successful_withdrawals,
            parent_fees: self.parent_fees,
            liquid: deposits.saturating_sub(liabilities),
            pending,
        }
    }

    /// Returns the complete canonical pending-withdrawal inventory used by
    /// candidate execution witnesses. The monetary state remains authoritative;
    /// this is only a deterministic, strictly request-ID-ordered projection.
    pub fn pending_withdrawal_entries(&self) -> Result<Vec<PendingWithdrawalEntry>, MonetaryError> {
        let mut entries = self
            .requests
            .iter()
            .filter(|(_, record)| !matches!(record.state, RequestState::Succeeded { .. }))
            .map(|(stored_key, record)| {
                let request_id = record.request.id().map_err(|_| MonetaryError::Encoding)?;
                if stored_key != &key(&request_id) {
                    return Err(MonetaryError::ReservationInvariant);
                }
                let amount = u128::from(record.request.parent_atomic_amount)
                    .checked_mul(u128::from(WEI_PER_PARENT_ATOMIC_UNIT))
                    .ok_or(MonetaryError::Arithmetic)?;
                let mut amount_wei = [0_u8; 32];
                amount_wei[16..].copy_from_slice(&amount.to_be_bytes());
                Ok(PendingWithdrawalEntry {
                    request_id,
                    amount_wei,
                })
            })
            .collect::<Result<Vec<_>, MonetaryError>>()?;
        entries.sort_unstable_by_key(|entry| entry.request_id);
        if entries
            .windows(2)
            .any(|pair| pair[0].request_id >= pair[1].request_id)
        {
            return Err(MonetaryError::ReservationInvariant);
        }
        Ok(entries)
    }

    pub fn verify(&self) -> Result<(), MonetaryError> {
        if !self.snapshot().is_conserved() {
            return Err(MonetaryError::SupplyInvariant);
        }
        self.verify_reservations()
    }

    pub fn expected_ctip_value(&self) -> Result<u64, MonetaryError> {
        let supply = self.snapshot();
        supply
            .deposits
            .checked_sub(supply.successful_withdrawals)
            .and_then(|value| value.checked_sub(supply.parent_fees))
            .ok_or(MonetaryError::Arithmetic)
    }

    pub fn reserved_nonterminal_gross(&self) -> Result<u64, MonetaryError> {
        self.bundles
            .values()
            .filter(|record| record.outcome.is_none())
            .flat_map(|record| record.bundle.requests.iter())
            .try_fold(0_u64, |total, request| {
                total
                    .checked_add(request.parent_atomic_amount)
                    .ok_or(MonetaryError::Arithmetic)
            })
    }

    pub fn next_bundle_sequence(&self) -> Result<u64, MonetaryError> {
        self.bundles
            .values()
            .map(|record| record.bundle.sequence)
            .max()
            .map_or(Ok(0), |sequence| {
                sequence.checked_add(1).ok_or(MonetaryError::Arithmetic)
            })
    }

    pub fn select_next_bundle(
        &self,
        authenticated_ctip_parent_atomic: u64,
    ) -> Result<Option<SelectedWithdrawalBundle>, MonetaryError> {
        if self.active_m6id()?.is_some() {
            return Ok(None);
        }
        let pending = self.requests.values().filter_map(|record| {
            matches!(
                record.state,
                RequestState::Requested | RequestState::Requeued
            )
            .then_some(record.request.clone())
        });
        Ok(select_next_bundle(
            self.next_bundle_sequence()?,
            pending,
            authenticated_ctip_parent_atomic,
            self.reserved_nonterminal_gross()?,
        )?)
    }

    fn verify_reservations(&self) -> Result<(), MonetaryError> {
        self.active_m6id()?;
        let mut reserved = BTreeSet::new();
        for record in self.requests.values() {
            validate_network_request(&record.request)?;
        }
        for record in self.bundles.values() {
            validate_exact_network_bundle(&record.bundle)?;
            if record.outcome.is_some() {
                continue;
            }
            let bundle_id = record.bundle.id().map_err(|_| MonetaryError::Encoding)?;
            for request in &record.bundle.requests {
                let request_id = request.id().map_err(|_| MonetaryError::Encoding)?;
                if !reserved.insert(request_id) {
                    return Err(MonetaryError::ReservationInvariant);
                }
                let request_record = self
                    .requests
                    .get(&key(&request_id))
                    .ok_or(MonetaryError::ReservationInvariant)?;
                if request_record.request != *request
                    || request_record.state != (RequestState::Bundled { bundle_id })
                {
                    return Err(MonetaryError::ReservationInvariant);
                }
            }
        }
        for record in self.requests.values() {
            let request_id = record.request.id().map_err(|_| MonetaryError::Encoding)?;
            match &record.state {
                RequestState::Requested | RequestState::Requeued => {
                    if reserved.contains(&request_id) {
                        return Err(MonetaryError::ReservationInvariant);
                    }
                }
                RequestState::Bundled { bundle_id } => {
                    let bundle = self
                        .bundles
                        .get(&key(bundle_id))
                        .ok_or(MonetaryError::ReservationInvariant)?;
                    if bundle.outcome.is_some()
                        || !bundle
                            .bundle
                            .requests
                            .iter()
                            .any(|request| request == &record.request)
                    {
                        return Err(MonetaryError::ReservationInvariant);
                    }
                }
                RequestState::Succeeded { bundle_id } => {
                    let bundle = self
                        .bundles
                        .get(&key(bundle_id))
                        .ok_or(MonetaryError::ReservationInvariant)?;
                    if bundle.outcome != Some(BundleOutcome::Succeeded)
                        || !bundle
                            .bundle
                            .requests
                            .iter()
                            .any(|request| request == &record.request)
                    {
                        return Err(MonetaryError::ReservationInvariant);
                    }
                }
            }
        }
        if self.reserved_nonterminal_gross()? > self.expected_ctip_value()? {
            return Err(MonetaryError::ReservationInvariant);
        }
        Ok(())
    }
}

fn key(id: &Hash32) -> String {
    hex::encode(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        withdrawal_network_policy::{WithdrawalNetworkPolicyError, construct_network_bundle},
        withdrawal_policy::WithdrawalPolicyError,
    };

    fn request(n: u8) -> WithdrawalRequest {
        WithdrawalRequest {
            evm_block_number: n as u64,
            transaction_index: 0,
            evm_tx_hash: [n; 32],
            evm_log_index: 0,
            requester: [2; 20],
            parent_destination: [vec![0x00, 0x14], vec![n; 20]].concat(),
            parent_atomic_amount: 1_000,
            max_parent_fee: 285,
        }
    }

    fn bundle(sequence: u64, requests: Vec<WithdrawalRequest>) -> WithdrawalBundle {
        construct_network_bundle(sequence, requests).unwrap().bundle
    }

    #[test]
    fn success_cannot_refund_or_repeat() {
        let mut state = MonetaryState::default();
        state.credit_deposit([1; 32], 5_000).unwrap();
        let request = request(1);
        state.request_withdrawal(request.clone()).unwrap();
        let bundle = bundle(0, vec![request]);
        let id = state.add_bundle(bundle, 5_000).unwrap();
        state.settle_bundle(id, BundleOutcome::Succeeded).unwrap();
        assert_eq!(
            state.settle_bundle(id, BundleOutcome::Failed),
            Err(MonetaryError::TerminalBundle)
        );
        assert_eq!(
            state.snapshot(),
            SupplySnapshot {
                deposits: 5_000,
                successful_withdrawals: 715,
                parent_fees: 285,
                liquid: 4_000,
                pending: 0
            }
        );
    }

    #[test]
    fn failed_bundle_requeues_exact_request() {
        let mut state = MonetaryState::default();
        state.credit_deposit([1; 32], 5_000).unwrap();
        let request = request(1);
        state.request_withdrawal(request.clone()).unwrap();
        let mut requests = vec![request];
        requests.sort_by_key(WithdrawalRequest::ordering_key);
        let id = state.add_bundle(bundle(0, requests), 5_000).unwrap();
        state.settle_bundle(id, BundleOutcome::Expired).unwrap();
        assert_eq!(state.snapshot().pending, 1_000);
    }

    #[test]
    fn replacement_must_preserve_exact_request_set() {
        let mut state = MonetaryState::default();
        state.credit_deposit([1; 32], 5_000).unwrap();
        let request = request(1);
        state.request_withdrawal(request.clone()).unwrap();
        let old = bundle(0, vec![request.clone()]);
        let old_id = state.add_bundle(old, 5_000).unwrap();
        let successor = bundle(1, vec![request]);
        let m6id = transaction_id(&successor.raw_parent_transaction);
        let successor_id = state.replace_bundle(old_id, successor).unwrap();
        assert_eq!(state.bundle_id_by_m6id(m6id), Some(successor_id));
        state
            .settle_bundle(successor_id, BundleOutcome::Succeeded)
            .unwrap();
        assert_eq!(state.snapshot().successful_withdrawals, 715);
    }

    #[test]
    fn withdrawal_cannot_exceed_authenticated_deposits() {
        let mut state = MonetaryState::default();
        state.credit_deposit([1; 32], 10).unwrap();
        assert_eq!(
            state.request_withdrawal(request(1)),
            Err(MonetaryError::SupplyInvariant)
        );
        assert_eq!(state.snapshot().pending, 0);
    }

    #[test]
    fn invalid_request_and_raw_m6_fail_without_partial_state_change() {
        let mut state = MonetaryState::default();
        state.credit_deposit([1; 32], 1_000).unwrap();
        let before_invalid_request = state.clone();
        let mut invalid = request(1);
        invalid.parent_destination = vec![0x51];
        assert!(matches!(
            state.request_withdrawal(invalid),
            Err(MonetaryError::WithdrawalNetworkPolicy(
                WithdrawalNetworkPolicyError::WithdrawalPolicy(
                    WithdrawalPolicyError::InvalidDestinationTemplate
                )
            ))
        ));
        assert_eq!(state, before_invalid_request);

        let request = request(2);
        state.request_withdrawal(request.clone()).unwrap();
        let before_bad_bundle = state.clone();
        let mut invalid_bundle = bundle(0, vec![request]);
        invalid_bundle.raw_parent_transaction[0] ^= 1;
        assert_eq!(
            state.add_bundle(invalid_bundle, 1_000),
            Err(MonetaryError::WithdrawalNetworkPolicy(
                WithdrawalNetworkPolicyError::RawM6Mismatch
            ))
        );
        assert_eq!(state, before_bad_bundle);
    }

    #[test]
    fn only_one_m6_bundle_can_be_nonterminal() {
        let mut state = MonetaryState::default();
        state.credit_deposit([1; 32], 3_000).unwrap();
        let first = request(1);
        let second = request(2);
        let third = request(3);
        for request in [first.clone(), second.clone(), third.clone()] {
            state.request_withdrawal(request).unwrap();
        }

        let selected = state.select_next_bundle(2_500).unwrap().unwrap();
        assert_eq!(selected.request_ids.len(), 2);
        let first_bundle_id = state.add_bundle(selected.bundle, 2_500).unwrap();
        assert_eq!(state.reserved_nonterminal_gross().unwrap(), 2_000);
        assert!(state.select_next_bundle(2_500).unwrap().is_none());
        assert!(state.active_m6id().unwrap().is_some());
        let before = state.clone();
        assert_eq!(
            state.add_bundle(bundle(1, vec![third.clone()]), 2_500),
            Err(MonetaryError::ActiveBundleExists)
        );
        assert_eq!(state, before);

        state
            .settle_bundle(first_bundle_id, BundleOutcome::Failed)
            .unwrap();
        let replayed = state.select_next_bundle(2_500).unwrap().unwrap();
        assert_eq!(replayed.request_ids.len(), 2);
        assert_eq!(replayed.bundle.requests, vec![first, second]);
        assert_eq!(state.snapshot().pending, 3_000);
        assert_eq!(state.active_m6id().unwrap(), None);
    }

    #[test]
    fn skipped_fifo_head_and_fee_changing_replacement_are_atomic_rejections() {
        let mut state = MonetaryState::default();
        state.credit_deposit([1; 32], 5_000).unwrap();
        let first = request(1);
        let second = request(2);
        state.request_withdrawal(first.clone()).unwrap();
        state.request_withdrawal(second.clone()).unwrap();

        let before_skip = state.clone();
        let skipped = bundle(0, vec![second.clone()]);
        assert_eq!(
            state.add_bundle(skipped, 5_000),
            Err(MonetaryError::BundleSelectionMismatch)
        );
        assert_eq!(state, before_skip);

        let selected = state.select_next_bundle(5_000).unwrap().unwrap();
        let old_id = state.add_bundle(selected.bundle, 5_000).unwrap();
        let before_replacement = state.clone();
        let mut changed = bundle(1, vec![first, second]);
        changed.parent_fee += 1;
        assert_eq!(
            state.replace_bundle(old_id, changed),
            Err(MonetaryError::WithdrawalNetworkPolicy(
                WithdrawalNetworkPolicyError::FeeMismatch
            ))
        );
        assert_eq!(state, before_replacement);
    }

    #[test]
    fn pending_execution_witness_inventory_is_sorted_exact_and_nonterminal() {
        let mut state = MonetaryState::default();
        state.credit_deposit([1; 32], 5_000).unwrap();
        let first = request(2);
        let second = request(1);
        state.request_withdrawal(first.clone()).unwrap();
        state.request_withdrawal(second.clone()).unwrap();

        let entries = state.pending_withdrawal_entries().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].request_id < entries[1].request_id);
        for entry in &entries {
            assert_eq!(
                entry.amount_u128().unwrap(),
                1_000_u128 * u128::from(WEI_PER_PARENT_ATOMIC_UNIT)
            );
        }

        let selected = state.select_next_bundle(5_000).unwrap().unwrap();
        let bundle_id = state.add_bundle(selected.bundle, 5_000).unwrap();
        state
            .settle_bundle(bundle_id, BundleOutcome::Succeeded)
            .unwrap();
        assert!(state.pending_withdrawal_entries().unwrap().is_empty());
    }

    #[test]
    fn stateful_replacement_outcome_and_raw_m6_mutation_corpus_is_atomic() {
        let outcomes = [
            BundleOutcome::Succeeded,
            BundleOutcome::Failed,
            BundleOutcome::Expired,
        ];
        let mut stateful_cases = 0_u64;
        for request_count in 1_u8..=3 {
            for replacement_depth in 0_u64..=3 {
                for outcome in outcomes {
                    let mut state = MonetaryState::default();
                    state.credit_deposit([0x41; 32], 10_000).unwrap();
                    let requests = (1..=request_count).map(request).collect::<Vec<_>>();
                    for request in &requests {
                        state.request_withdrawal(request.clone()).unwrap();
                    }
                    let selected = state.select_next_bundle(10_000).unwrap().unwrap();
                    assert_eq!(selected.bundle.requests, requests);
                    let mut bundle_id = state.add_bundle(selected.bundle, 10_000).unwrap();
                    for sequence in 1..=replacement_depth {
                        bundle_id = state
                            .replace_bundle(bundle_id, bundle(sequence, requests.clone()))
                            .unwrap();
                        state.verify().unwrap();
                    }
                    state.settle_bundle(bundle_id, outcome).unwrap();
                    state.verify().unwrap();
                    assert!(state.snapshot().is_conserved());
                    let terminal = state.clone();
                    for repeated in outcomes {
                        assert_eq!(
                            state.settle_bundle(bundle_id, repeated),
                            Err(MonetaryError::TerminalBundle)
                        );
                        assert_eq!(state, terminal);
                        stateful_cases += 1;
                    }
                }
            }
        }

        let mut baseline = MonetaryState::default();
        baseline.credit_deposit([0x51; 32], 10_000).unwrap();
        let requests = vec![request(1), request(2), request(3)];
        for request in &requests {
            baseline.request_withdrawal(request.clone()).unwrap();
        }
        let canonical = bundle(0, requests);
        let mut raw_mutations = 0_u64;
        for byte_index in 0..canonical.raw_parent_transaction.len() {
            for bit in 0..8 {
                let mut state = baseline.clone();
                let before = state.clone();
                let mut mutated = canonical.clone();
                mutated.raw_parent_transaction[byte_index] ^= 1 << bit;
                assert_eq!(
                    state.add_bundle(mutated, 10_000),
                    Err(MonetaryError::WithdrawalNetworkPolicy(
                        WithdrawalNetworkPolicyError::RawM6Mismatch
                    ))
                );
                assert_eq!(state, before);
                raw_mutations += 1;
            }
        }
        eprintln!(
            "MONETARY_STATEFUL_CORPUS stateful_cases={stateful_cases} raw_m6_bit_mutations={raw_mutations}"
        );
    }
}
