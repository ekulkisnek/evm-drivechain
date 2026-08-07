//! Consensus-visible withdrawal destination, dust, fee-allocation, and M6 policy.
//!
//! The total bundle fee and maximum parent-transaction weight are intentionally
//! supplied by separate, not-yet-frozen network rules. This module only
//! validates and allocates an already selected total fee.

use std::collections::BTreeSet;

use drivechain_types::{Hash32, WithdrawalBundle, WithdrawalRequest};
use thiserror::Error;

use crate::m6::{BlindedM6, M6Error, M6Payout, MAX_M6_PAYOUTS, construct_blinded_m6_outputs};

pub const EXPECTED_SIDECHAIN_SLOT: u8 = 6;
pub const MAX_PARENT_MONEY: u64 = 2_100_000_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationTemplate {
    P2pkh,
    P2sh,
    P2wpkhV0,
    P2wshV0,
    P2trV1,
}

impl DestinationTemplate {
    pub const fn dust_parent_atomic(self) -> u64 {
        match self {
            Self::P2pkh => 546,
            Self::P2sh => 540,
            Self::P2wpkhV0 => 294,
            Self::P2wshV0 | Self::P2trV1 => 330,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConstructedWithdrawalM6 {
    pub request_ids: Vec<Hash32>,
    pub allocated_fees: Vec<u64>,
    pub payouts: Vec<u64>,
    pub blinded_m6: BlindedM6,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WithdrawalPolicyError {
    #[error("withdrawal bundle must contain at least one request")]
    EmptyBundle,
    #[error("withdrawal bundle contains too many requests")]
    TooManyRequests,
    #[error("withdrawal bundle uses the wrong sidechain slot")]
    WrongSlot,
    #[error("withdrawal destination is not an allowed exact script template")]
    InvalidDestinationTemplate,
    #[error("withdrawal amount is outside the frozen parent-money range")]
    InvalidParentAmount,
    #[error("maximum parent fee must be less than the withdrawal amount")]
    MaximumFeeNotBelowAmount,
    #[error("maximum fee could reduce the payout below its frozen dust floor")]
    DustAfterMaximumFee,
    #[error("withdrawal request has an invalid canonical encoding")]
    InvalidRequestEncoding,
    #[error("withdrawal bundle contains a duplicate request")]
    DuplicateRequest,
    #[error("withdrawal requests are not in strict canonical order")]
    NoncanonicalRequestOrder,
    #[error("aggregate withdrawal amount exceeds the frozen parent-money range")]
    AggregateParentAmountOverflow,
    #[error("bundle fee exceeds the frozen parent-money range")]
    InvalidBundleFee,
    #[error("bundle fee exceeds the sum of authenticated request fee caps")]
    FeeCapacityExceeded,
    #[error("withdrawal fee arithmetic failed")]
    Arithmetic,
    #[error("canonical M6 construction failed: {0}")]
    M6(#[from] M6Error),
    #[error("bundle raw parent transaction is not the canonical policy result")]
    RawM6Mismatch,
}

pub fn parse_destination(
    script_pubkey: &[u8],
) -> Result<DestinationTemplate, WithdrawalPolicyError> {
    let template = match script_pubkey {
        [0x76, 0xa9, 0x14, payload @ .., 0x88, 0xac] if payload.len() == 20 => {
            DestinationTemplate::P2pkh
        }
        [0xa9, 0x14, payload @ .., 0x87] if payload.len() == 20 => DestinationTemplate::P2sh,
        [0x00, 0x14, payload @ ..] if payload.len() == 20 => DestinationTemplate::P2wpkhV0,
        [0x00, 0x20, payload @ ..] if payload.len() == 32 => DestinationTemplate::P2wshV0,
        [0x51, 0x20, payload @ ..] if payload.len() == 32 => DestinationTemplate::P2trV1,
        _ => return Err(WithdrawalPolicyError::InvalidDestinationTemplate),
    };
    Ok(template)
}

pub fn validate_request(
    request: &WithdrawalRequest,
) -> Result<DestinationTemplate, WithdrawalPolicyError> {
    let template = parse_destination(&request.parent_destination)?;
    if request.parent_atomic_amount == 0 || request.parent_atomic_amount > MAX_PARENT_MONEY {
        return Err(WithdrawalPolicyError::InvalidParentAmount);
    }
    if request.max_parent_fee >= request.parent_atomic_amount {
        return Err(WithdrawalPolicyError::MaximumFeeNotBelowAmount);
    }
    if request.parent_atomic_amount - request.max_parent_fee < template.dust_parent_atomic() {
        return Err(WithdrawalPolicyError::DustAfterMaximumFee);
    }
    request
        .id()
        .map_err(|_| WithdrawalPolicyError::InvalidRequestEncoding)?;
    Ok(template)
}

pub fn allocate_bundle_fee(
    requests: &[WithdrawalRequest],
    bundle_fee_parent_atomic: u64,
) -> Result<Vec<u64>, WithdrawalPolicyError> {
    if requests.is_empty() {
        return Err(WithdrawalPolicyError::EmptyBundle);
    }
    if requests.len() > MAX_M6_PAYOUTS {
        return Err(WithdrawalPolicyError::TooManyRequests);
    }
    if bundle_fee_parent_atomic > MAX_PARENT_MONEY {
        return Err(WithdrawalPolicyError::InvalidBundleFee);
    }

    let mut identifiers = BTreeSet::new();
    let mut keys = Vec::with_capacity(requests.len());
    let mut maximum_fees = Vec::with_capacity(requests.len());
    let mut gross = 0_u64;
    for request in requests {
        validate_request(request)?;
        let identifier = request
            .id()
            .map_err(|_| WithdrawalPolicyError::InvalidRequestEncoding)?;
        if !identifiers.insert(identifier) {
            return Err(WithdrawalPolicyError::DuplicateRequest);
        }
        keys.push((
            request.evm_block_number,
            request.transaction_index,
            request.evm_log_index,
            identifier,
        ));
        gross = gross
            .checked_add(request.parent_atomic_amount)
            .filter(|total| *total <= MAX_PARENT_MONEY)
            .ok_or(WithdrawalPolicyError::AggregateParentAmountOverflow)?;
        maximum_fees.push(request.max_parent_fee);
    }
    if keys.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(WithdrawalPolicyError::NoncanonicalRequestOrder);
    }
    let fee_capacity = maximum_fees.iter().try_fold(0_u64, |total, value| {
        total
            .checked_add(*value)
            .ok_or(WithdrawalPolicyError::Arithmetic)
    })?;
    if bundle_fee_parent_atomic > fee_capacity {
        return Err(WithdrawalPolicyError::FeeCapacityExceeded);
    }

    let mut allocated = vec![0_u64; requests.len()];
    let mut remaining = bundle_fee_parent_atomic;
    while remaining != 0 {
        let active: Vec<_> = maximum_fees
            .iter()
            .enumerate()
            .filter_map(|(index, cap)| (allocated[index] < *cap).then_some(index))
            .collect();
        if active.is_empty() {
            return Err(WithdrawalPolicyError::FeeCapacityExceeded);
        }
        let active_count =
            u64::try_from(active.len()).map_err(|_| WithdrawalPolicyError::Arithmetic)?;
        let quotient = remaining / active_count;
        let remainder = remaining % active_count;
        if quotient == 0 {
            for index in active
                .into_iter()
                .take(usize::try_from(remaining).map_err(|_| WithdrawalPolicyError::Arithmetic)?)
            {
                allocated[index] = allocated[index]
                    .checked_add(1)
                    .ok_or(WithdrawalPolicyError::Arithmetic)?;
            }
            break;
        }

        let mut spent = 0_u64;
        for (rank, index) in active.into_iter().enumerate() {
            let extra = u64::from(
                u64::try_from(rank).map_err(|_| WithdrawalPolicyError::Arithmetic)? < remainder,
            );
            let offer = quotient
                .checked_add(extra)
                .ok_or(WithdrawalPolicyError::Arithmetic)?;
            let capacity = maximum_fees[index] - allocated[index];
            let increment = offer.min(capacity);
            allocated[index] = allocated[index]
                .checked_add(increment)
                .ok_or(WithdrawalPolicyError::Arithmetic)?;
            spent = spent
                .checked_add(increment)
                .ok_or(WithdrawalPolicyError::Arithmetic)?;
        }
        if spent == 0 || spent > remaining {
            return Err(WithdrawalPolicyError::Arithmetic);
        }
        remaining -= spent;
    }

    if allocated.iter().try_fold(0_u64, |total, value| {
        total
            .checked_add(*value)
            .ok_or(WithdrawalPolicyError::Arithmetic)
    })? != bundle_fee_parent_atomic
    {
        return Err(WithdrawalPolicyError::Arithmetic);
    }
    Ok(allocated)
}

pub fn construct_withdrawal_m6(
    requests: &[WithdrawalRequest],
    bundle_fee_parent_atomic: u64,
) -> Result<ConstructedWithdrawalM6, WithdrawalPolicyError> {
    let allocated_fees = allocate_bundle_fee(requests, bundle_fee_parent_atomic)?;
    let payouts: Vec<_> = requests
        .iter()
        .zip(&allocated_fees)
        .map(|(request, allocated_fee)| request.parent_atomic_amount - allocated_fee)
        .collect();
    let m6_payouts: Vec<_> = requests
        .iter()
        .zip(&payouts)
        .map(|(request, payout)| M6Payout {
            value_parent_atomic: *payout,
            script_pubkey: &request.parent_destination,
        })
        .collect();
    let blinded_m6 = construct_blinded_m6_outputs(bundle_fee_parent_atomic, &m6_payouts)?;
    let request_ids = requests
        .iter()
        .map(|request| {
            request
                .id()
                .map_err(|_| WithdrawalPolicyError::InvalidRequestEncoding)
        })
        .collect::<Result<_, _>>()?;
    Ok(ConstructedWithdrawalM6 {
        request_ids,
        allocated_fees,
        payouts,
        blinded_m6,
    })
}

pub fn validate_bundle(
    bundle: &WithdrawalBundle,
) -> Result<ConstructedWithdrawalM6, WithdrawalPolicyError> {
    if bundle.slot != EXPECTED_SIDECHAIN_SLOT {
        return Err(WithdrawalPolicyError::WrongSlot);
    }
    let constructed = construct_withdrawal_m6(&bundle.requests, bundle.parent_fee)?;
    if bundle.raw_parent_transaction != constructed.blinded_m6.raw_transaction {
        return Err(WithdrawalPolicyError::RawM6Mismatch);
    }
    Ok(constructed)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Deserialize)]
    struct Corpus {
        positive: Vec<PositiveVector>,
        negative: Vec<NegativeVector>,
    }

    #[derive(Deserialize)]
    struct PositiveVector {
        bundle_fee_parent_atomic: u64,
        requests: Vec<JsonRequest>,
        expected: Expected,
    }

    #[derive(Deserialize)]
    struct NegativeVector {
        expected_error: String,
        bundle_fee_parent_atomic: u64,
        requests: Vec<JsonRequest>,
    }

    #[derive(Clone, Deserialize)]
    struct JsonRequest {
        evm_block_number: u64,
        transaction_index: u32,
        evm_tx_hash: String,
        evm_log_index: u32,
        requester: String,
        parent_destination: String,
        parent_atomic_amount: u64,
        max_parent_fee: u64,
    }

    #[derive(Deserialize)]
    struct Expected {
        request_ids: Vec<String>,
        allocated_fees: Vec<u64>,
        payouts: Vec<u64>,
        raw_blinded_m6: String,
        m6id: String,
    }

    impl JsonRequest {
        fn to_request(&self) -> WithdrawalRequest {
            WithdrawalRequest {
                evm_block_number: self.evm_block_number,
                transaction_index: self.transaction_index,
                evm_tx_hash: fixed_hex(&self.evm_tx_hash),
                evm_log_index: self.evm_log_index,
                requester: fixed_hex(&self.requester),
                parent_destination: hex::decode(&self.parent_destination).unwrap(),
                parent_atomic_amount: self.parent_atomic_amount,
                max_parent_fee: self.max_parent_fee,
            }
        }
    }

    fn fixed_hex<const N: usize>(value: &str) -> [u8; N] {
        hex::decode(value).unwrap().try_into().unwrap()
    }

    fn corpus() -> Corpus {
        serde_json::from_str(include_str!(
            "../../../test-vectors/withdrawal-policy-v1.json"
        ))
        .unwrap()
    }

    fn error_code(error: &WithdrawalPolicyError) -> &'static str {
        match error {
            WithdrawalPolicyError::InvalidDestinationTemplate => "invalid_destination_template",
            WithdrawalPolicyError::DustAfterMaximumFee => "dust_after_maximum_fee",
            WithdrawalPolicyError::FeeCapacityExceeded => "fee_capacity_exceeded",
            WithdrawalPolicyError::NoncanonicalRequestOrder => "noncanonical_request_order",
            WithdrawalPolicyError::DuplicateRequest => "duplicate_request",
            WithdrawalPolicyError::AggregateParentAmountOverflow => {
                "aggregate_parent_amount_overflow"
            }
            WithdrawalPolicyError::MaximumFeeNotBelowAmount => "maximum_fee_not_below_amount",
            _ => "other",
        }
    }

    #[test]
    fn matches_every_frozen_positive_vector_byte_for_byte() {
        for vector in corpus().positive {
            let requests: Vec<_> = vector
                .requests
                .iter()
                .map(JsonRequest::to_request)
                .collect();
            let actual =
                construct_withdrawal_m6(&requests, vector.bundle_fee_parent_atomic).unwrap();
            assert_eq!(
                actual
                    .request_ids
                    .iter()
                    .map(hex::encode)
                    .collect::<Vec<_>>(),
                vector.expected.request_ids
            );
            assert_eq!(actual.allocated_fees, vector.expected.allocated_fees);
            assert_eq!(actual.payouts, vector.expected.payouts);
            assert_eq!(
                hex::encode(actual.blinded_m6.raw_transaction),
                vector.expected.raw_blinded_m6
            );
            assert_eq!(hex::encode(actual.blinded_m6.m6id), vector.expected.m6id);
        }
    }

    #[test]
    fn matches_every_frozen_adversarial_vector() {
        for vector in corpus().negative {
            let requests: Vec<_> = vector
                .requests
                .iter()
                .map(JsonRequest::to_request)
                .collect();
            let error =
                construct_withdrawal_m6(&requests, vector.bundle_fee_parent_atomic).unwrap_err();
            assert_eq!(error_code(&error), vector.expected_error);
        }
    }

    #[test]
    fn exhaustively_conserves_small_fee_cap_space() {
        let base = corpus().positive[0].requests[0].clone();
        for first in 0..4_u64 {
            for second in 0..4_u64 {
                for third in 0..4_u64 {
                    for fourth in 0..4_u64 {
                        let caps = [first, second, third, fourth];
                        let requests: Vec<_> = caps
                            .iter()
                            .enumerate()
                            .map(|(index, cap)| {
                                let mut request = base.to_request();
                                request.evm_block_number = 100;
                                request.transaction_index = index as u32;
                                request.evm_tx_hash[31] = index as u8 + 1;
                                request.requester[19] = index as u8 + 1;
                                request.parent_atomic_amount = 1_000;
                                request.max_parent_fee = *cap;
                                request
                            })
                            .collect();
                        for total_fee in 0..=caps.iter().sum() {
                            let first = allocate_bundle_fee(&requests, total_fee).unwrap();
                            let second = allocate_bundle_fee(&requests.clone(), total_fee).unwrap();
                            assert_eq!(first, second);
                            assert_eq!(first.iter().sum::<u64>(), total_fee);
                            assert!(
                                first
                                    .iter()
                                    .zip(caps)
                                    .all(|(allocation, cap)| *allocation <= cap)
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn exact_destination_templates_and_dust_floors_are_frozen() {
        let cases = [
            (
                [vec![0x76, 0xa9, 0x14], vec![0x11; 20], vec![0x88, 0xac]].concat(),
                DestinationTemplate::P2pkh,
                546,
            ),
            (
                [vec![0xa9, 0x14], vec![0x22; 20], vec![0x87]].concat(),
                DestinationTemplate::P2sh,
                540,
            ),
            (
                [vec![0x00, 0x14], vec![0x33; 20]].concat(),
                DestinationTemplate::P2wpkhV0,
                294,
            ),
            (
                [vec![0x00, 0x20], vec![0x44; 32]].concat(),
                DestinationTemplate::P2wshV0,
                330,
            ),
            (
                [vec![0x51, 0x20], vec![0x55; 32]].concat(),
                DestinationTemplate::P2trV1,
                330,
            ),
        ];
        for (script, expected, dust) in cases {
            let actual = parse_destination(&script).unwrap();
            assert_eq!(actual, expected);
            assert_eq!(actual.dust_parent_atomic(), dust);
        }
    }

    #[test]
    fn bundle_validation_requires_exact_canonical_m6_bytes() {
        let requests: Vec<_> = corpus().positive[0]
            .requests
            .iter()
            .map(JsonRequest::to_request)
            .collect();
        let constructed = construct_withdrawal_m6(&requests, 600).unwrap();
        let mut bundle = WithdrawalBundle {
            slot: EXPECTED_SIDECHAIN_SLOT,
            sequence: 1,
            requests,
            parent_fee: 600,
            raw_parent_transaction: constructed.blinded_m6.raw_transaction,
        };
        validate_bundle(&bundle).unwrap();
        bundle.raw_parent_transaction[0] ^= 1;
        assert_eq!(
            validate_bundle(&bundle),
            Err(WithdrawalPolicyError::RawM6Mismatch)
        );
    }
}
