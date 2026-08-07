//! Consensus-visible parent fee, exact M6 weight, and FIFO-prefix policy.

use std::collections::BTreeSet;

use drivechain_types::{Hash32, WithdrawalBundle, WithdrawalRequest};
use thiserror::Error;

use crate::withdrawal_policy::{WithdrawalPolicyError, construct_withdrawal_m6, validate_request};

pub const FEE_RATE_PARENT_ATOMIC_PER_KVB: u64 = 3_000;
pub const MAX_UNBLINDED_M6_WEIGHT_WU: u64 = 400_000;
pub const MAX_UNBLINDED_M6_VBYTES: u64 = MAX_UNBLINDED_M6_WEIGHT_WU / 4;
pub const MAX_REQUESTS_PER_BUNDLE: usize = 4_096;
const FIXED_UNBLINDED_BYTES_EXCEPT_OUTPUT_COUNT: u64 = 63;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedWithdrawalBundle {
    pub bundle: WithdrawalBundle,
    pub request_ids: Vec<Hash32>,
    pub vbytes: u64,
    pub weight_wu: u64,
    pub available_ctip_parent_atomic: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WithdrawalNetworkPolicyError {
    #[error("withdrawal policy violation: {0}")]
    WithdrawalPolicy(#[from] WithdrawalPolicyError),
    #[error("withdrawal bundle must contain at least one request")]
    EmptyBundle,
    #[error("withdrawal bundle contains too many requests")]
    TooManyRequests,
    #[error("withdrawal bundle exceeds the frozen unblinded M6 weight limit")]
    WeightExceeded,
    #[error("withdrawal request maximum parent fee is below its network floor")]
    MaxFeeBelowNetworkFloor,
    #[error("withdrawal bundle contains a duplicate request")]
    DuplicateRequest,
    #[error("withdrawal requests are not in strict canonical order")]
    NoncanonicalRequestOrder,
    #[error("reserved nonterminal withdrawal gross exceeds authenticated CTIP")]
    ReservedGrossExceedsCtip,
    #[error("withdrawal fee-cap invariant failed after valid admission")]
    FeeCapacityInvariant,
    #[error("withdrawal bundle fee differs from the frozen formula")]
    FeeMismatch,
    #[error("withdrawal bundle raw M6 differs from the frozen formula")]
    RawM6Mismatch,
    #[error("withdrawal bundle is not the deterministic next canonical prefix")]
    SelectionMismatch,
    #[error("withdrawal network-policy arithmetic failed")]
    Arithmetic,
}

pub const fn compact_size_length(value: u64) -> u64 {
    match value {
        0..=252 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn serialized_output_size(script_length: usize) -> Result<u64, WithdrawalNetworkPolicyError> {
    let script_length =
        u64::try_from(script_length).map_err(|_| WithdrawalNetworkPolicyError::Arithmetic)?;
    8_u64
        .checked_add(compact_size_length(script_length))
        .and_then(|value| value.checked_add(script_length))
        .ok_or(WithdrawalNetworkPolicyError::Arithmetic)
}

pub fn exact_unblinded_m6_vbytes(
    requests: &[WithdrawalRequest],
) -> Result<u64, WithdrawalNetworkPolicyError> {
    if requests.is_empty() {
        return Err(WithdrawalNetworkPolicyError::EmptyBundle);
    }
    if requests.len() > MAX_REQUESTS_PER_BUNDLE {
        return Err(WithdrawalNetworkPolicyError::TooManyRequests);
    }
    let request_count =
        u64::try_from(requests.len()).map_err(|_| WithdrawalNetworkPolicyError::Arithmetic)?;
    let mut vbytes = FIXED_UNBLINDED_BYTES_EXCEPT_OUTPUT_COUNT
        .checked_add(compact_size_length(
            request_count
                .checked_add(1)
                .ok_or(WithdrawalNetworkPolicyError::Arithmetic)?,
        ))
        .ok_or(WithdrawalNetworkPolicyError::Arithmetic)?;
    for request in requests {
        validate_request(request)?;
        vbytes = vbytes
            .checked_add(serialized_output_size(request.parent_destination.len())?)
            .ok_or(WithdrawalNetworkPolicyError::Arithmetic)?;
    }
    Ok(vbytes)
}

pub fn exact_unblinded_m6_weight(
    requests: &[WithdrawalRequest],
) -> Result<u64, WithdrawalNetworkPolicyError> {
    exact_unblinded_m6_vbytes(requests)?
        .checked_mul(4)
        .ok_or(WithdrawalNetworkPolicyError::Arithmetic)
}

pub fn formula_fee_for_vbytes(vbytes: u64) -> Result<u64, WithdrawalNetworkPolicyError> {
    if vbytes == 0 {
        return Err(WithdrawalNetworkPolicyError::Arithmetic);
    }
    FEE_RATE_PARENT_ATOMIC_PER_KVB
        .checked_mul(vbytes)
        .and_then(|value| value.checked_add(999))
        .map(|value| value / 1_000)
        .ok_or(WithdrawalNetworkPolicyError::Arithmetic)
}

pub fn solo_fee_floor(request: &WithdrawalRequest) -> Result<u64, WithdrawalNetworkPolicyError> {
    formula_fee_for_vbytes(exact_unblinded_m6_vbytes(std::slice::from_ref(request))?)
}

pub fn validate_network_request(
    request: &WithdrawalRequest,
) -> Result<u64, WithdrawalNetworkPolicyError> {
    validate_request(request)?;
    let floor = solo_fee_floor(request)?;
    if request.max_parent_fee < floor {
        return Err(WithdrawalNetworkPolicyError::MaxFeeBelowNetworkFloor);
    }
    Ok(floor)
}

pub fn canonical_requests(
    requests: impl IntoIterator<Item = WithdrawalRequest>,
) -> Result<Vec<WithdrawalRequest>, WithdrawalNetworkPolicyError> {
    let mut identifiers = BTreeSet::new();
    let mut ordered = Vec::new();
    for request in requests {
        validate_network_request(&request)?;
        let identifier = request
            .id()
            .map_err(|_| WithdrawalNetworkPolicyError::Arithmetic)?;
        if !identifiers.insert(identifier) {
            return Err(WithdrawalNetworkPolicyError::DuplicateRequest);
        }
        ordered.push(request);
    }
    ordered.sort_by_key(WithdrawalRequest::ordering_key);
    Ok(ordered)
}

pub fn construct_network_bundle(
    sequence: u64,
    requests: Vec<WithdrawalRequest>,
) -> Result<SelectedWithdrawalBundle, WithdrawalNetworkPolicyError> {
    if requests
        .windows(2)
        .any(|pair| pair[0].ordering_key() >= pair[1].ordering_key())
    {
        return Err(WithdrawalNetworkPolicyError::NoncanonicalRequestOrder);
    }
    let request_ids = requests
        .iter()
        .map(|request| {
            validate_network_request(request)?;
            request
                .id()
                .map_err(|_| WithdrawalNetworkPolicyError::Arithmetic)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let vbytes = exact_unblinded_m6_vbytes(&requests)?;
    let weight_wu = vbytes
        .checked_mul(4)
        .ok_or(WithdrawalNetworkPolicyError::Arithmetic)?;
    if weight_wu > MAX_UNBLINDED_M6_WEIGHT_WU {
        return Err(WithdrawalNetworkPolicyError::WeightExceeded);
    }
    let parent_fee = formula_fee_for_vbytes(vbytes)?;
    let fee_capacity = requests.iter().try_fold(0_u64, |total, request| {
        total
            .checked_add(request.max_parent_fee)
            .ok_or(WithdrawalNetworkPolicyError::Arithmetic)
    })?;
    if parent_fee > fee_capacity {
        return Err(WithdrawalNetworkPolicyError::FeeCapacityInvariant);
    }
    let constructed = construct_withdrawal_m6(&requests, parent_fee)?;
    Ok(SelectedWithdrawalBundle {
        bundle: WithdrawalBundle {
            slot: 6,
            sequence,
            requests,
            parent_fee,
            raw_parent_transaction: constructed.blinded_m6.raw_transaction,
        },
        request_ids,
        vbytes,
        weight_wu,
        available_ctip_parent_atomic: 0,
    })
}

pub fn validate_exact_network_bundle(
    bundle: &WithdrawalBundle,
) -> Result<SelectedWithdrawalBundle, WithdrawalNetworkPolicyError> {
    let expected = construct_network_bundle(bundle.sequence, bundle.requests.clone())?;
    if bundle.parent_fee != expected.bundle.parent_fee {
        return Err(WithdrawalNetworkPolicyError::FeeMismatch);
    }
    if bundle.raw_parent_transaction != expected.bundle.raw_parent_transaction {
        return Err(WithdrawalNetworkPolicyError::RawM6Mismatch);
    }
    if bundle.slot != expected.bundle.slot {
        return Err(WithdrawalNetworkPolicyError::SelectionMismatch);
    }
    Ok(expected)
}

pub fn select_next_bundle(
    sequence: u64,
    pending_requests: impl IntoIterator<Item = WithdrawalRequest>,
    authenticated_ctip_parent_atomic: u64,
    reserved_nonterminal_gross_parent_atomic: u64,
) -> Result<Option<SelectedWithdrawalBundle>, WithdrawalNetworkPolicyError> {
    let available = authenticated_ctip_parent_atomic
        .checked_sub(reserved_nonterminal_gross_parent_atomic)
        .ok_or(WithdrawalNetworkPolicyError::ReservedGrossExceedsCtip)?;
    let ordered = canonical_requests(pending_requests)?;
    if ordered.is_empty() {
        return Ok(None);
    }

    let mut selected = Vec::new();
    let mut selected_gross = 0_u64;
    let mut selected_payout_bytes = 0_u64;
    for request in ordered {
        if selected.len() == MAX_REQUESTS_PER_BUNDLE {
            break;
        }
        let candidate_gross = selected_gross
            .checked_add(request.parent_atomic_amount)
            .ok_or(WithdrawalNetworkPolicyError::Arithmetic)?;
        if candidate_gross > available {
            break;
        }
        let candidate_count = u64::try_from(selected.len() + 1)
            .map_err(|_| WithdrawalNetworkPolicyError::Arithmetic)?;
        let candidate_payout_bytes = selected_payout_bytes
            .checked_add(serialized_output_size(request.parent_destination.len())?)
            .ok_or(WithdrawalNetworkPolicyError::Arithmetic)?;
        let candidate_vbytes = FIXED_UNBLINDED_BYTES_EXCEPT_OUTPUT_COUNT
            .checked_add(compact_size_length(
                candidate_count
                    .checked_add(1)
                    .ok_or(WithdrawalNetworkPolicyError::Arithmetic)?,
            ))
            .and_then(|value| value.checked_add(candidate_payout_bytes))
            .ok_or(WithdrawalNetworkPolicyError::Arithmetic)?;
        if candidate_vbytes
            .checked_mul(4)
            .ok_or(WithdrawalNetworkPolicyError::Arithmetic)?
            > MAX_UNBLINDED_M6_WEIGHT_WU
        {
            break;
        }
        selected.push(request);
        selected_gross = candidate_gross;
        selected_payout_bytes = candidate_payout_bytes;
    }
    if selected.is_empty() {
        return Ok(None);
    }
    let mut result = construct_network_bundle(sequence, selected)?;
    result.available_ctip_parent_atomic = available;
    Ok(Some(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        m6::transaction_id,
        withdrawal_policy::{construct_withdrawal_m6, parse_destination},
    };
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    const VECTOR_BYTES: &[u8] =
        include_bytes!("../../../test-vectors/withdrawal-bundle-network-policy-v1.json");

    fn cases() -> Vec<Value> {
        serde_json::from_slice::<Value>(VECTOR_BYTES).unwrap()["cases"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn case(name: &str) -> Value {
        cases()
            .into_iter()
            .find(|case| case["name"] == name)
            .unwrap()
    }

    fn decode_fixed<const N: usize>(value: &Value) -> [u8; N] {
        hex::decode(value.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn request_from_value(value: &Value) -> WithdrawalRequest {
        WithdrawalRequest {
            evm_block_number: value["evm_block_number"].as_u64().unwrap(),
            transaction_index: u32::try_from(value["transaction_index"].as_u64().unwrap()).unwrap(),
            evm_tx_hash: decode_fixed(&value["evm_tx_hash"]),
            evm_log_index: u32::try_from(value["evm_log_index"].as_u64().unwrap()).unwrap(),
            requester: decode_fixed(&value["requester"]),
            parent_destination: hex::decode(value["parent_destination"].as_str().unwrap()).unwrap(),
            parent_atomic_amount: value["parent_atomic_amount"].as_u64().unwrap(),
            max_parent_fee: value["max_parent_fee"].as_u64().unwrap(),
        }
    }

    fn generated_request(
        index: u32,
        template: &str,
        block: u64,
        amount: u64,
        cap: u64,
    ) -> WithdrawalRequest {
        let low = index as u8;
        let parent_destination = match template {
            "p2pkh" => [vec![0x76, 0xa9, 0x14], vec![low; 20], vec![0x88, 0xac]].concat(),
            "p2sh" => [vec![0xa9, 0x14], vec![low; 20], vec![0x87]].concat(),
            "p2wpkh_v0" => [vec![0x00, 0x14], vec![low; 20]].concat(),
            "p2wsh_v0" => {
                let digest = Sha256::digest(format!("wsh{index}").as_bytes());
                [vec![0x00, 0x20], digest.to_vec()].concat()
            }
            "p2tr_v1" => {
                let digest = Sha256::digest(format!("tr{index}").as_bytes());
                [vec![0x51, 0x20], digest.to_vec()].concat()
            }
            _ => panic!("unknown template"),
        };
        let mut evm_tx_hash = [0_u8; 32];
        evm_tx_hash[28..].copy_from_slice(&index.to_be_bytes());
        WithdrawalRequest {
            evm_block_number: block,
            transaction_index: index,
            evm_tx_hash,
            evm_log_index: 0,
            requester: [low; 20],
            parent_destination,
            parent_atomic_amount: amount,
            max_parent_fee: cap,
        }
    }

    #[test]
    fn frozen_vector_file_and_template_floors_are_exact() {
        assert_eq!(
            hex::encode(Sha256::digest(VECTOR_BYTES)),
            "5962f445d9743fc7f96c1a60f44976b7bffea80604f38ada4087a1d1e040c106"
        );
        let case = case("template_solo_fee_and_minimum_gross_floors");
        for (index, template) in case["templates"].as_array().unwrap().iter().enumerate() {
            let request = generated_request(
                u32::try_from(index + 1).unwrap(),
                template["name"].as_str().unwrap(),
                1,
                template["minimum_gross"].as_u64().unwrap(),
                template["fee_floor"].as_u64().unwrap(),
            );
            assert_eq!(
                exact_unblinded_m6_vbytes(std::slice::from_ref(&request)).unwrap(),
                template["solo_vbytes"].as_u64().unwrap()
            );
            assert_eq!(
                exact_unblinded_m6_weight(std::slice::from_ref(&request)).unwrap(),
                template["solo_weight_wu"].as_u64().unwrap()
            );
            assert_eq!(
                validate_network_request(&request).unwrap(),
                template["fee_floor"].as_u64().unwrap()
            );
            assert_eq!(
                request.parent_atomic_amount - request.max_parent_fee,
                parse_destination(&request.parent_destination)
                    .unwrap()
                    .dust_parent_atomic()
            );
        }
    }

    #[test]
    fn single_request_and_formula_fee_candidates_match_exact_bytes() {
        let single = case("single_p2wpkh_exact_fee_and_dust_floor");
        let selected = select_next_bundle(
            0,
            [request_from_value(&single["request"])],
            single["authenticated_ctip"].as_u64().unwrap(),
            0,
        )
        .unwrap()
        .unwrap();
        let expected = &single["expected"];
        assert_eq!(selected.vbytes, expected["vbytes"].as_u64().unwrap());
        assert_eq!(selected.weight_wu, expected["weight_wu"].as_u64().unwrap());
        assert_eq!(
            selected.bundle.parent_fee,
            expected["total_fee"].as_u64().unwrap()
        );
        assert_eq!(
            hex::encode(&selected.bundle.raw_parent_transaction),
            expected["raw_blinded_m6"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(transaction_id(&selected.bundle.raw_parent_transaction)),
            expected["m6id"].as_str().unwrap()
        );
        assert_eq!(
            selected
                .request_ids
                .iter()
                .map(hex::encode)
                .collect::<Vec<_>>(),
            expected["request_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_str().unwrap())
                .collect::<Vec<_>>()
        );

        let variants = case("fee_below_or_above_formula_changes_bytes_and_is_rejected");
        let request = request_from_value(&variants["request"]);
        for variant in variants["variants"].as_array().unwrap() {
            let fee = variant["fee"].as_u64().unwrap();
            let raw = construct_withdrawal_m6(std::slice::from_ref(&request), fee)
                .unwrap()
                .blinded_m6
                .raw_transaction;
            assert_eq!(
                hex::encode(&raw),
                variant["raw_blinded_m6"].as_str().unwrap()
            );
            let bundle = WithdrawalBundle {
                slot: 6,
                sequence: 0,
                requests: vec![request.clone()],
                parent_fee: fee,
                raw_parent_transaction: raw,
            };
            if fee == variants["formula_fee"].as_u64().unwrap() {
                validate_exact_network_bundle(&bundle).unwrap();
            } else {
                assert_eq!(
                    validate_exact_network_bundle(&bundle),
                    Err(WithdrawalNetworkPolicyError::FeeMismatch)
                );
            }
        }
    }

    #[test]
    fn ctip_reservation_permutation_and_compact_size_boundaries_are_exact() {
        let reservation = case("ctip_reservation_and_caller_permutation_select_same_prefix");
        let generated = [2, 0, 1]
            .into_iter()
            .map(|index| generated_request(index, "p2wpkh_v0", 200, 1_000, 285))
            .collect::<Vec<_>>();
        let selected = select_next_bundle(7, generated.clone(), 3_000, 1_000)
            .unwrap()
            .unwrap();
        let expected = &reservation["expected"];
        assert_eq!(
            selected
                .bundle
                .requests
                .iter()
                .map(|request| request.transaction_index)
                .collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert_eq!(
            selected.available_ctip_parent_atomic,
            expected["available_ctip"].as_u64().unwrap()
        );
        assert_eq!(selected.vbytes, expected["vbytes"].as_u64().unwrap());
        assert_eq!(selected.weight_wu, expected["weight_wu"].as_u64().unwrap());
        assert_eq!(
            hex::encode(&selected.bundle.raw_parent_transaction),
            expected["raw_blinded_m6"].as_str().unwrap()
        );
        let replay = select_next_bundle(7, generated.into_iter().rev(), 3_000, 1_000)
            .unwrap()
            .unwrap();
        assert_eq!(selected, replay);

        let compact = case("compact_size_output_count_boundary");
        for expected in compact["prefixes"].as_array().unwrap() {
            let count = usize::try_from(expected["request_count"].as_u64().unwrap()).unwrap();
            let requests = (0..count)
                .map(|index| generated_request(index as u32, "p2wpkh_v0", 500, 10_000, 285))
                .collect::<Vec<_>>();
            assert_eq!(
                compact_size_length(expected["total_output_count"].as_u64().unwrap()),
                expected["output_count_compact_size_bytes"]
                    .as_u64()
                    .unwrap()
            );
            assert_eq!(
                exact_unblinded_m6_vbytes(&requests).unwrap(),
                expected["vbytes"].as_u64().unwrap()
            );
            assert_eq!(
                exact_unblinded_m6_weight(&requests).unwrap(),
                expected["weight_wu"].as_u64().unwrap()
            );
            assert_eq!(
                formula_fee_for_vbytes(exact_unblinded_m6_vbytes(&requests).unwrap()).unwrap(),
                expected["fee"].as_u64().unwrap()
            );
        }
    }

    fn assert_maximum_prefix(case_name: &str, template: &str) {
        let case = case(case_name);
        let generator = &case["generator"];
        let requests = (0..generator["count"].as_u64().unwrap())
            .map(|index| {
                generated_request(
                    index as u32,
                    template,
                    generator["evm_block_number"].as_u64().unwrap(),
                    generator["parent_atomic_amount"].as_u64().unwrap(),
                    generator["max_parent_fee"].as_u64().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let selected = select_next_bundle(
            0,
            requests.clone(),
            case["authenticated_ctip"].as_u64().unwrap(),
            0,
        )
        .unwrap()
        .unwrap();
        let expected = &case["expected"];
        assert_eq!(
            selected.bundle.requests.len(),
            expected["selected_count"].as_u64().unwrap() as usize
        );
        assert_eq!(
            selected.vbytes,
            expected["selected_vbytes"].as_u64().unwrap()
        );
        assert_eq!(
            selected.weight_wu,
            expected["selected_weight_wu"].as_u64().unwrap()
        );
        assert_eq!(
            selected.bundle.parent_fee,
            expected["total_fee"].as_u64().unwrap()
        );
        assert_eq!(
            selected.bundle.raw_parent_transaction.len(),
            expected["raw_blinded_bytes"].as_u64().unwrap() as usize
        );
        assert_eq!(
            hex::encode(Sha256::digest(&selected.bundle.raw_parent_transaction)),
            expected["raw_blinded_sha256"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(transaction_id(&selected.bundle.raw_parent_transaction)),
            expected["m6id"].as_str().unwrap()
        );
        let ordered = canonical_requests(requests).unwrap();
        assert_eq!(
            exact_unblinded_m6_weight(
                &ordered[..expected["selected_count"].as_u64().unwrap() as usize + 1]
            )
            .unwrap(),
            expected["weight_with_next_request_wu"].as_u64().unwrap()
        );
    }

    #[test]
    fn longest_prefix_stops_at_exact_weight_boundary_for_both_script_sizes() {
        assert_maximum_prefix("p2wpkh_longest_prefix_at_400000_weight", "p2wpkh_v0");
        assert_maximum_prefix("p2tr_longest_prefix_at_400000_weight", "p2tr_v1");
    }

    #[test]
    fn malformed_admission_and_impossible_reservation_fail_closed() {
        let below = case("cap_one_below_p2wpkh_floor");
        assert_eq!(
            validate_network_request(&request_from_value(&below["request"])),
            Err(WithdrawalNetworkPolicyError::MaxFeeBelowNetworkFloor)
        );
        assert_eq!(
            select_next_bundle(0, Vec::<WithdrawalRequest>::new(), 999, 1_000),
            Err(WithdrawalNetworkPolicyError::ReservedGrossExceedsCtip)
        );
    }
}
