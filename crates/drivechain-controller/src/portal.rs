//! Canonical extraction of withdrawal requests from authenticated EVM receipts.
//!
//! The caller must construct [`AuthenticatedPortalLog`] from the canonical
//! Reth block and receipt arrays, never from RPC responses. Logs from other
//! addresses are not candidates; once a log is presented here it must match
//! the frozen portal exactly or the block fails closed.

use std::collections::BTreeSet;

use drivechain_types::{Address20, Hash32, WithdrawalRequest};
use thiserror::Error;

use crate::withdrawal_network_policy::validate_network_request;

pub const EVM_CHAIN_ID: u64 = 1_337;
pub const WITHDRAWAL_PORTAL_ADDRESS: Address20 =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0];
pub const WITHDRAWAL_REQUESTED_SIGNATURE: &str =
    "WithdrawalRequested(address,bytes,uint256,uint256)";
pub const WITHDRAWAL_REQUESTED_TOPIC: Hash32 = [
    0xda, 0x84, 0x77, 0x84, 0x31, 0xbb, 0x51, 0xdc, 0x5e, 0xaf, 0x42, 0xfb, 0x06, 0x9d, 0xc6, 0xf3,
    0xb2, 0xd0, 0x68, 0x86, 0xad, 0xe2, 0x30, 0x13, 0x7c, 0x5d, 0xc0, 0xd2, 0x26, 0xd4, 0xfa, 0x00,
];
pub const WEI_PER_PARENT_ATOMIC_UNIT: u64 = 10_000_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPortalLog {
    pub chain_id: u64,
    pub evm_block_number: u64,
    pub transaction_index: u32,
    pub evm_tx_hash: Hash32,
    pub evm_log_index: u32,
    pub contract_address: Address20,
    pub receipt_succeeded: bool,
    pub topics: Vec<Hash32>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedWithdrawal {
    pub request: WithdrawalRequest,
    pub request_id: Hash32,
    pub amount_wei: [u8; 32],
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PortalExtractionError {
    #[error("receipt belongs to the wrong EVM chain")]
    WrongChain,
    #[error("candidate log was not emitted by the reserved withdrawal portal")]
    WrongPortal,
    #[error("withdrawal event came from a failed receipt")]
    FailedReceipt,
    #[error("withdrawal event topics are not the frozen canonical topics")]
    InvalidTopics,
    #[error("withdrawal event data is not the frozen canonical ABI encoding")]
    NoncanonicalData,
    #[error("withdrawal request violates the frozen admission policy: {0}")]
    Policy(String),
    #[error("withdrawal logs are not in strict canonical receipt order")]
    NoncanonicalOrder,
    #[error("withdrawal log replays an already extracted request identifier")]
    DuplicateRequest,
    #[error("withdrawal native-value conversion overflowed")]
    AmountOverflow,
}

pub fn decode_portal_log(
    log: &AuthenticatedPortalLog,
) -> Result<ExtractedWithdrawal, PortalExtractionError> {
    if log.chain_id != EVM_CHAIN_ID {
        return Err(PortalExtractionError::WrongChain);
    }
    if log.contract_address != WITHDRAWAL_PORTAL_ADDRESS {
        return Err(PortalExtractionError::WrongPortal);
    }
    if !log.receipt_succeeded {
        return Err(PortalExtractionError::FailedReceipt);
    }
    if log.topics.len() != 2
        || log.topics[0] != WITHDRAWAL_REQUESTED_TOPIC
        || log.topics[1][..12] != [0; 12]
    {
        return Err(PortalExtractionError::InvalidTopics);
    }

    // ABI head: destination offset, amount, maximum fee. The dynamic bytes
    // tail begins with its length and is padded to one exact 32-byte boundary.
    if log.data.len() < 128 || !log.data.len().is_multiple_of(32) {
        return Err(PortalExtractionError::NoncanonicalData);
    }
    if word_to_u64(&log.data[0..32])? != 96 {
        return Err(PortalExtractionError::NoncanonicalData);
    }
    let parent_atomic_amount = word_to_u64(&log.data[32..64])?;
    let max_parent_fee = word_to_u64(&log.data[64..96])?;
    let destination_len = usize::try_from(word_to_u64(&log.data[96..128])?)
        .map_err(|_| PortalExtractionError::NoncanonicalData)?;
    if destination_len == 0 || destination_len > usize::from(u16::MAX) {
        return Err(PortalExtractionError::NoncanonicalData);
    }
    let padded_len = destination_len
        .checked_add(31)
        .map(|value| value & !31)
        .ok_or(PortalExtractionError::NoncanonicalData)?;
    let expected_len = 128_usize
        .checked_add(padded_len)
        .ok_or(PortalExtractionError::NoncanonicalData)?;
    if log.data.len() != expected_len
        || log.data[128 + destination_len..expected_len]
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err(PortalExtractionError::NoncanonicalData);
    }

    let mut requester = [0_u8; 20];
    requester.copy_from_slice(&log.topics[1][12..]);
    let request = WithdrawalRequest {
        evm_block_number: log.evm_block_number,
        transaction_index: log.transaction_index,
        evm_tx_hash: log.evm_tx_hash,
        evm_log_index: log.evm_log_index,
        requester,
        parent_destination: log.data[128..128 + destination_len].to_vec(),
        parent_atomic_amount,
        max_parent_fee,
    };
    validate_network_request(&request)
        .map_err(|error| PortalExtractionError::Policy(error.to_string()))?;
    let request_id = request
        .id()
        .map_err(|error| PortalExtractionError::Policy(error.to_string()))?;
    let amount_wei = u128::from(parent_atomic_amount)
        .checked_mul(u128::from(WEI_PER_PARENT_ATOMIC_UNIT))
        .ok_or(PortalExtractionError::AmountOverflow)?;

    Ok(ExtractedWithdrawal {
        request,
        request_id,
        amount_wei: u128_word(amount_wei),
    })
}

pub fn extract_portal_logs(
    logs: &[AuthenticatedPortalLog],
) -> Result<Vec<ExtractedWithdrawal>, PortalExtractionError> {
    let mut extracted = Vec::with_capacity(logs.len());
    let mut previous_key = None;
    let mut identifiers = BTreeSet::new();
    for log in logs {
        if log.contract_address != WITHDRAWAL_PORTAL_ADDRESS
            || log.topics.first() != Some(&WITHDRAWAL_REQUESTED_TOPIC)
        {
            continue;
        }
        let withdrawal = decode_portal_log(log)?;
        let key = withdrawal.request.ordering_key();
        if !identifiers.insert(withdrawal.request_id) {
            return Err(PortalExtractionError::DuplicateRequest);
        }
        if previous_key.is_some_and(|previous| previous >= key) {
            return Err(PortalExtractionError::NoncanonicalOrder);
        }
        previous_key = Some(key);
        extracted.push(withdrawal);
    }
    Ok(extracted)
}

fn word_to_u64(word: &[u8]) -> Result<u64, PortalExtractionError> {
    if word.len() != 32 || word[..24] != [0; 24] {
        return Err(PortalExtractionError::NoncanonicalData);
    }
    Ok(u64::from_be_bytes(
        word[24..]
            .try_into()
            .map_err(|_| PortalExtractionError::NoncanonicalData)?,
    ))
}

fn u128_word(value: u128) -> [u8; 32] {
    let mut word = [0_u8; 32];
    word[16..].copy_from_slice(&value.to_be_bytes());
    word
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p2wpkh(byte: u8) -> Vec<u8> {
        let mut script = vec![0x00, 0x14];
        script.extend([byte; 20]);
        script
    }

    fn encode_event(destination: &[u8], amount: u64, max_fee: u64) -> Vec<u8> {
        let padded = (destination.len() + 31) & !31;
        let mut data = vec![0_u8; 128 + padded];
        data[24..32].copy_from_slice(&96_u64.to_be_bytes());
        data[56..64].copy_from_slice(&amount.to_be_bytes());
        data[88..96].copy_from_slice(&max_fee.to_be_bytes());
        data[120..128].copy_from_slice(&(destination.len() as u64).to_be_bytes());
        data[128..128 + destination.len()].copy_from_slice(destination);
        data
    }

    fn log(tx_index: u32, log_index: u32, amount: u64) -> AuthenticatedPortalLog {
        let mut requester_topic = [0_u8; 32];
        requester_topic[12..].copy_from_slice(&[0x44; 20]);
        AuthenticatedPortalLog {
            chain_id: EVM_CHAIN_ID,
            evm_block_number: 7,
            transaction_index: tx_index,
            evm_tx_hash: [u8::try_from(tx_index).unwrap_or(0); 32],
            evm_log_index: log_index,
            contract_address: WITHDRAWAL_PORTAL_ADDRESS,
            receipt_succeeded: true,
            topics: vec![WITHDRAWAL_REQUESTED_TOPIC, requester_topic],
            data: encode_event(&p2wpkh(0x22), amount, 285),
        }
    }

    #[test]
    fn decodes_frozen_event_and_native_amount_exactly() {
        let decoded = decode_portal_log(&log(2, 4, 10_000)).unwrap();
        assert_eq!(decoded.request.requester, [0x44; 20]);
        assert_eq!(decoded.request.parent_destination, p2wpkh(0x22));
        assert_eq!(decoded.request.parent_atomic_amount, 10_000);
        assert_eq!(decoded.request.max_parent_fee, 285);
        assert_eq!(decoded.amount_wei, u128_word(100_000_000_000_000_u128));
        assert_eq!(
            decoded.request.ordering_key(),
            (7, 2, 4, decoded.request_id)
        );
    }

    #[test]
    fn extracts_only_strict_receipt_order() {
        let logs = vec![log(1, 0, 10_000), log(1, 2, 20_000), log(2, 3, 30_000)];
        let decoded = extract_portal_logs(&logs).unwrap();
        assert_eq!(decoded.len(), 3);

        let mut reordered = logs.clone();
        reordered.swap(0, 1);
        assert_eq!(
            extract_portal_logs(&reordered),
            Err(PortalExtractionError::NoncanonicalOrder)
        );
        let replayed = vec![logs[0].clone(), logs[0].clone()];
        assert_eq!(
            extract_portal_logs(&replayed),
            Err(PortalExtractionError::DuplicateRequest)
        );
    }

    #[test]
    fn receipt_scan_ignores_spoofed_and_unrelated_logs() {
        let mut spoofed = log(1, 0, 10_000);
        spoofed.contract_address[19] ^= 1;
        let mut unrelated = log(1, 1, 10_000);
        unrelated.topics[0] = [0x55; 32];

        assert!(
            extract_portal_logs(&[spoofed, unrelated])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rejects_wrong_chain_portal_failed_receipt_and_topics() {
        let mut candidate = log(1, 0, 10_000);
        candidate.chain_id += 1;
        assert_eq!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::WrongChain)
        );
        candidate = log(1, 0, 10_000);
        candidate.contract_address[19] ^= 1;
        assert_eq!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::WrongPortal)
        );
        candidate = log(1, 0, 10_000);
        candidate.receipt_succeeded = false;
        assert_eq!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::FailedReceipt)
        );
        candidate = log(1, 0, 10_000);
        candidate.topics[1][0] = 1;
        assert_eq!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::InvalidTopics)
        );
    }

    #[test]
    fn rejects_noncanonical_abi_amounts_padding_and_trailing_data() {
        let mut candidate = log(1, 0, 10_000);
        candidate.data[0] = 1;
        assert_eq!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::NoncanonicalData)
        );
        candidate = log(1, 0, 10_000);
        candidate.data[31] = 64;
        assert_eq!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::NoncanonicalData)
        );
        candidate = log(1, 0, 10_000);
        candidate.data[32] = 1;
        assert_eq!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::NoncanonicalData)
        );
        candidate = log(1, 0, 10_000);
        *candidate.data.last_mut().unwrap() = 1;
        assert_eq!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::NoncanonicalData)
        );
        candidate = log(1, 0, 10_000);
        candidate.data.extend([0; 32]);
        assert_eq!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::NoncanonicalData)
        );
    }

    #[test]
    fn rejects_policy_invalid_amount_fee_and_destination() {
        let mut candidate = log(1, 0, 0);
        assert!(matches!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::Policy(_))
        ));
        candidate = log(1, 0, 10_000);
        candidate.data[88..96].copy_from_slice(&10_000_u64.to_be_bytes());
        assert!(matches!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::Policy(_))
        ));
        candidate = log(1, 0, 10_000);
        candidate.data = encode_event(&[0x6a, 0x00], 10_000, 285);
        assert!(matches!(
            decode_portal_log(&candidate),
            Err(PortalExtractionError::Policy(_))
        ));
    }
}
