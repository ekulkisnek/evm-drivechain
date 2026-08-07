#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub type Hash32 = [u8; 32];
pub type Address20 = [u8; 20];

const DEPOSIT_DOMAIN: &[u8] = b"evmdc/deposit/v1\0";
const WITHDRAWAL_REQUEST_DOMAIN: &[u8] = b"evmdc/withdrawal-request/v1\0";
const WITHDRAWAL_BUNDLE_DOMAIN: &[u8] = b"evmdc/withdrawal-bundle/v1\0";
const WITHDRAWAL_SET_DOMAIN: &[u8] = b"evmdc/withdrawal-set/v1\0";
const SYSTEM_BATCH_DOMAIN: &[u8] = b"evmdc/system-batch/v1\0";
const BLOCK_SIDECAR_DOMAIN_V2: &[u8] = b"evmdc/block-sidecar/v2\0";
const PARENT_EVENT_DOMAIN: &[u8] = b"evmdc/parent-event/v1\0";
const PARENT_BATCH_DOMAIN: &[u8] = b"evmdc/parent-event-batch/v1\0";
const DRIVECHAIN_ROOT_DOMAIN: &[u8] = b"evmdc/drivechain-root/v1\0";
const DRIVECHAIN_ROOT_DOMAIN_V3: &[u8] = b"evmdc/drivechain-root/v3\0";
const PENDING_WITHDRAWALS_ROOT_DOMAIN: &[u8] = b"evmdc/pending-withdrawals/v1\0";
const CANDIDATE_EXECUTION_WITNESS_ROOT_DOMAIN_V2: &[u8] = b"evmdc/candidate-execution-witness/v2\0";

pub const CANDIDATE_EXECUTION_WITNESS_VERSION_V2: u16 = 2;
pub const DRIVECHAIN_METADATA_VERSION_V2: u16 = 2;
pub const DRIVECHAIN_METADATA_VERSION_V3: u16 = 3;
pub const WEI_PER_PARENT_ATOMIC_UNIT: u64 = 10_000_000_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EncodingError {
    #[error("unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("empty parent destination")]
    EmptyDestination,
    #[error("parent destination exceeds u16 encoding")]
    DestinationTooLong,
    #[error("event payload exceeds u32 encoding")]
    PayloadTooLong,
    #[error("event list exceeds u32 encoding")]
    TooManyEvents,
    #[error("events are not strictly ordered by cursor")]
    EventOrder,
    #[error("batch current cursor does not equal final event cursor")]
    CurrentCursorMismatch,
    #[error("empty event batch must not advance cursor")]
    EmptyBatchCursorMismatch,
    #[error("list exceeds u32 encoding")]
    ListTooLong,
    #[error("withdrawal bundle is empty")]
    EmptyBundle,
    #[error("withdrawal requests are not strictly ordered")]
    WithdrawalOrder,
    #[error("pending withdrawals are not strictly ordered by request identifier")]
    PendingWithdrawalOrder,
    #[error("pending withdrawal amount is zero, inexact, or outside the supported native range")]
    InvalidPendingWithdrawalAmount,
    #[error("pending withdrawal total overflows the supported native range")]
    PendingWithdrawalTotalOverflow,
    #[error("candidate execution witness is malformed")]
    InvalidCandidateExecutionWitness,
    #[error("zero amount is forbidden")]
    ZeroAmount,
    #[error("fee exceeds withdrawal amount")]
    FeeExceedsAmount,
    #[error("encoded value has the wrong length")]
    InvalidLength,
    #[error("encoded value contains trailing data")]
    TrailingData,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: Hash32,
    pub vout: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cursor {
    pub parent_height: u32,
    pub parent_hash: Hash32,
    pub event_index: u32,
}

impl Cursor {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.parent_height.to_be_bytes());
        out.extend_from_slice(&self.parent_hash);
        out.extend_from_slice(&self.event_index.to_be_bytes());
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Deposit {
    pub slot: u8,
    pub sequence: u64,
    pub outpoint: OutPoint,
    pub recipient: Address20,
    pub parent_atomic_amount: u64,
}

impl Deposit {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(78);
        out.push(1);
        out.push(self.slot);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.outpoint.txid);
        out.extend_from_slice(&self.outpoint.vout.to_be_bytes());
        out.extend_from_slice(&self.recipient);
        out.extend_from_slice(&self.parent_atomic_amount.to_be_bytes());
        out
    }

    pub fn id(&self) -> Hash32 {
        domain_hash(DEPOSIT_DOMAIN, &self.encode())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, EncodingError> {
        const LENGTH: usize = 74;
        if bytes.len() < LENGTH {
            return Err(EncodingError::InvalidLength);
        }
        if bytes.len() > LENGTH {
            return Err(EncodingError::TrailingData);
        }
        if bytes[0] != 1 {
            return Err(EncodingError::UnsupportedVersion(u16::from(bytes[0])));
        }
        let mut offset = 2;
        let sequence = take_u64(bytes, &mut offset)?;
        let txid = take_array::<32>(bytes, &mut offset)?;
        let vout = take_u32(bytes, &mut offset)?;
        let recipient = take_array::<20>(bytes, &mut offset)?;
        let parent_atomic_amount = take_u64(bytes, &mut offset)?;
        if parent_atomic_amount == 0 {
            return Err(EncodingError::ZeroAmount);
        }
        Ok(Self {
            slot: bytes[1],
            sequence,
            outpoint: OutPoint { txid, vout },
            recipient,
            parent_atomic_amount,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawalRequest {
    pub evm_block_number: u64,
    pub transaction_index: u32,
    pub evm_tx_hash: Hash32,
    pub evm_log_index: u32,
    pub requester: Address20,
    pub parent_destination: Vec<u8>,
    pub parent_atomic_amount: u64,
    pub max_parent_fee: u64,
}

impl WithdrawalRequest {
    pub fn ordering_key(&self) -> (u64, u32, u32, Hash32) {
        (
            self.evm_block_number,
            self.transaction_index,
            self.evm_log_index,
            self.id().unwrap_or([0xff; 32]),
        )
    }

    pub fn encode(&self) -> Result<Vec<u8>, EncodingError> {
        if self.parent_destination.is_empty() {
            return Err(EncodingError::EmptyDestination);
        }
        let length = u16::try_from(self.parent_destination.len())
            .map_err(|_| EncodingError::DestinationTooLong)?;
        if self.parent_atomic_amount == 0 {
            return Err(EncodingError::ZeroAmount);
        }
        if self.max_parent_fee >= self.parent_atomic_amount {
            return Err(EncodingError::FeeExceedsAmount);
        }
        let mut out = Vec::with_capacity(87 + self.parent_destination.len());
        out.push(1);
        out.extend_from_slice(&self.evm_block_number.to_be_bytes());
        out.extend_from_slice(&self.transaction_index.to_be_bytes());
        out.extend_from_slice(&self.evm_tx_hash);
        out.extend_from_slice(&self.evm_log_index.to_be_bytes());
        out.extend_from_slice(&self.requester);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&self.parent_destination);
        out.extend_from_slice(&self.parent_atomic_amount.to_be_bytes());
        out.extend_from_slice(&self.max_parent_fee.to_be_bytes());
        Ok(out)
    }

    pub fn id(&self) -> Result<Hash32, EncodingError> {
        Ok(domain_hash(WITHDRAWAL_REQUEST_DOMAIN, &self.encode()?))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WithdrawalBundle {
    pub slot: u8,
    pub sequence: u64,
    pub requests: Vec<WithdrawalRequest>,
    pub parent_fee: u64,
    pub raw_parent_transaction: Vec<u8>,
}

impl WithdrawalBundle {
    pub fn encode(&self) -> Result<Vec<u8>, EncodingError> {
        if self.requests.is_empty() {
            return Err(EncodingError::EmptyBundle);
        }
        let count = u32::try_from(self.requests.len()).map_err(|_| EncodingError::ListTooLong)?;
        let mut previous = None;
        let mut total = 0_u64;
        let mut out = vec![1, self.slot];
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        for request in &self.requests {
            let id = request.id()?;
            let key = request.ordering_key();
            if previous.is_some_and(|prior| prior >= key) {
                return Err(EncodingError::WithdrawalOrder);
            }
            previous = Some(key);
            total = total
                .checked_add(request.parent_atomic_amount)
                .ok_or(EncodingError::PayloadTooLong)?;
            out.extend_from_slice(&id);
        }
        if self.parent_fee >= total {
            return Err(EncodingError::FeeExceedsAmount);
        }
        out.extend_from_slice(&self.parent_fee.to_be_bytes());
        let tx_len = u32::try_from(self.raw_parent_transaction.len())
            .map_err(|_| EncodingError::PayloadTooLong)?;
        out.extend_from_slice(&tx_len.to_be_bytes());
        out.extend_from_slice(&self.raw_parent_transaction);
        Ok(out)
    }

    pub fn id(&self) -> Result<Hash32, EncodingError> {
        Ok(domain_hash(WITHDRAWAL_BUNDLE_DOMAIN, &self.encode()?))
    }

    pub fn requests_root(&self) -> Result<Hash32, EncodingError> {
        let mut payload = Vec::with_capacity(4 + self.requests.len() * 32);
        payload.extend_from_slice(&(self.requests.len() as u32).to_be_bytes());
        for request in &self.requests {
            payload.extend_from_slice(&request.id()?);
        }
        Ok(domain_hash(WITHDRAWAL_SET_DOMAIN, &payload))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[repr(u8)]
pub enum BundleOutcome {
    Succeeded = 1,
    Failed = 2,
    Expired = 3,
    Replaced = 4,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum SystemOperation {
    CreditDeposit {
        deposit_id: Hash32,
        recipient: Address20,
        amount_wei: [u8; 32],
    },
    SettleBundle {
        bundle_id: Hash32,
        outcome: BundleOutcome,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct SystemOperationBatch {
    pub parent_hash: Hash32,
    pub operations: Vec<SystemOperation>,
}

impl SystemOperationBatch {
    pub fn root(&self) -> Result<Hash32, EncodingError> {
        let count = u32::try_from(self.operations.len()).map_err(|_| EncodingError::ListTooLong)?;
        let mut out = Vec::new();
        out.push(1);
        out.extend_from_slice(&self.parent_hash);
        out.extend_from_slice(&count.to_be_bytes());
        for operation in &self.operations {
            match operation {
                SystemOperation::CreditDeposit {
                    deposit_id,
                    recipient,
                    amount_wei,
                } => {
                    out.push(1);
                    out.extend_from_slice(deposit_id);
                    out.extend_from_slice(recipient);
                    out.extend_from_slice(amount_wei);
                }
                SystemOperation::SettleBundle { bundle_id, outcome } => {
                    out.push(2);
                    out.extend_from_slice(bundle_id);
                    out.push(*outcome as u8);
                }
            }
        }
        Ok(domain_hash(SYSTEM_BATCH_DOMAIN, &out))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DrivechainBlockSidecar {
    pub protocol_version: u16,
    pub parent_anchor: Hash32,
    pub drivechain_root: Hash32,
    pub system_operations_root: Hash32,
    pub withdrawal_root: Hash32,
    /// The sole nonterminal BIP300 withdrawal bundle committed by this block.
    /// `None` is an explicit consensus value, not missing evidence.
    pub active_m6id: Option<Hash32>,
}

impl DrivechainBlockSidecar {
    pub fn id(&self) -> Result<Hash32, EncodingError> {
        if self.protocol_version != 2 {
            return Err(EncodingError::UnsupportedVersion(self.protocol_version));
        }
        let mut out = Vec::with_capacity(163);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.parent_anchor);
        out.extend_from_slice(&self.drivechain_root);
        out.extend_from_slice(&self.system_operations_root);
        out.extend_from_slice(&self.withdrawal_root);
        match self.active_m6id {
            None => out.push(0),
            Some(m6id) => {
                out.push(1);
                out.extend_from_slice(&m6id);
            }
        }
        Ok(domain_hash(BLOCK_SIDECAR_DOMAIN_V2, &out))
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct SupplySnapshot {
    pub deposits: u64,
    pub successful_withdrawals: u64,
    pub parent_fees: u64,
    pub liquid: u64,
    pub pending: u64,
}

impl SupplySnapshot {
    pub fn is_conserved(&self) -> bool {
        self.successful_withdrawals
            .checked_add(self.parent_fees)
            .and_then(|v| v.checked_add(self.liquid))
            .and_then(|v| v.checked_add(self.pending))
            == Some(self.deposits)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[repr(u8)]
pub enum ParentEventTag {
    Deposit = 1,
    BundleSucceeded = 2,
    BundleFailed = 3,
    BundleExpired = 4,
    BundleReplaced = 5,
    /// The stock enforcer reports submission separately from terminal outcomes.
    BundleSubmitted = 6,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ParentEvent {
    pub cursor: Cursor,
    pub tag: ParentEventTag,
    pub payload: Vec<u8>,
}

impl ParentEvent {
    pub fn encode(&self) -> Result<Vec<u8>, EncodingError> {
        let length =
            u32::try_from(self.payload.len()).map_err(|_| EncodingError::PayloadTooLong)?;
        let mut out = Vec::with_capacity(46 + self.payload.len());
        out.push(1);
        self.cursor.encode_into(&mut out);
        out.push(self.tag as u8);
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn id(&self) -> Result<Hash32, EncodingError> {
        Ok(domain_hash(PARENT_EVENT_DOMAIN, &self.encode()?))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ParentEventBatch {
    pub slot: u8,
    pub previous_cursor: Cursor,
    pub current_cursor: Cursor,
    pub events: Vec<ParentEvent>,
}

impl ParentEventBatch {
    pub fn encode(&self) -> Result<Vec<u8>, EncodingError> {
        for pair in self.events.windows(2) {
            if pair[0].cursor >= pair[1].cursor {
                return Err(EncodingError::EventOrder);
            }
        }
        match self.events.last() {
            Some(event) if event.cursor != self.current_cursor => {
                return Err(EncodingError::CurrentCursorMismatch);
            }
            None if self.previous_cursor != self.current_cursor => {
                return Err(EncodingError::EmptyBatchCursorMismatch);
            }
            _ => {}
        }
        let count = u32::try_from(self.events.len()).map_err(|_| EncodingError::TooManyEvents)?;
        let mut out = Vec::new();
        out.push(1);
        out.push(self.slot);
        self.previous_cursor.encode_into(&mut out);
        self.current_cursor.encode_into(&mut out);
        out.extend_from_slice(&count.to_be_bytes());
        for event in &self.events {
            out.extend_from_slice(&event.encode()?);
        }
        Ok(out)
    }

    pub fn root(&self) -> Result<Hash32, EncodingError> {
        Ok(domain_hash(PARENT_BATCH_DOMAIN, &self.encode()?))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DrivechainMetadata {
    pub slot: u8,
    pub previous_parent_height: u32,
    pub previous_parent_hash: Hash32,
    pub current_cursor: Cursor,
    pub parent_events_root: Hash32,
    pub pending_withdrawals_root: Hash32,
}

impl DrivechainMetadata {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(143);
        out.extend_from_slice(&1_u16.to_be_bytes());
        out.push(self.slot);
        out.extend_from_slice(&self.previous_parent_height.to_be_bytes());
        out.extend_from_slice(&self.previous_parent_hash);
        self.current_cursor.encode_into(&mut out);
        out.extend_from_slice(&self.parent_events_root);
        out.extend_from_slice(&self.pending_withdrawals_root);
        out
    }

    pub fn drivechain_root(&self) -> Hash32 {
        domain_hash(DRIVECHAIN_ROOT_DOMAIN, &self.encode())
    }
}

/// Canonical pending-withdrawal entry at the post-system/pre-ordinary
/// execution boundary. Entries are ordered strictly by `request_id`.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PendingWithdrawalEntry {
    pub request_id: Hash32,
    pub amount_wei: [u8; 32],
}

impl PendingWithdrawalEntry {
    pub fn amount_u128(self) -> Result<u128, EncodingError> {
        if self.amount_wei[..16] != [0; 16] {
            return Err(EncodingError::InvalidPendingWithdrawalAmount);
        }
        let amount = u128::from_be_bytes(
            self.amount_wei[16..]
                .try_into()
                .map_err(|_| EncodingError::InvalidPendingWithdrawalAmount)?,
        );
        if amount == 0 || amount % u128::from(WEI_PER_PARENT_ATOMIC_UNIT) != 0 {
            return Err(EncodingError::InvalidPendingWithdrawalAmount);
        }
        Ok(amount)
    }
}

/// The only execution-boundary witness supported by v1.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CandidateExecutionBoundary {
    PostSystemPreOrdinary,
}

impl CandidateExecutionBoundary {
    const fn tag(self) -> u8 {
        match self {
            Self::PostSystemPreOrdinary => 1,
        }
    }
}

/// Restart-stable consensus witness captured after authenticated settlements
/// and deposits, before ordinary transactions and portal-log extraction.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateExecutionWitnessV2 {
    pub version: u16,
    pub boundary: CandidateExecutionBoundary,
    pub sidechain_slot: u8,
    pub parent_anchor_hash: Hash32,
    pub parent_anchor_height: u32,
    pub parent_anchor_timestamp: u64,
    pub current_cursor: Cursor,
    pub parent_events_root: Hash32,
    pub pending_withdrawals: Vec<PendingWithdrawalEntry>,
}

impl CandidateExecutionWitnessV2 {
    pub fn validate(&self) -> Result<(), EncodingError> {
        if self.version != CANDIDATE_EXECUTION_WITNESS_VERSION_V2 {
            return Err(EncodingError::UnsupportedVersion(self.version));
        }
        if self.sidechain_slot == 0
            || self.current_cursor.parent_height > self.parent_anchor_height
            || (self.current_cursor.parent_height == self.parent_anchor_height
                && self.current_cursor.parent_hash != self.parent_anchor_hash)
        {
            return Err(EncodingError::InvalidCandidateExecutionWitness);
        }
        let mut previous = None;
        let mut total = 0_u128;
        for entry in &self.pending_withdrawals {
            if previous.is_some_and(|request_id| request_id >= entry.request_id) {
                return Err(EncodingError::PendingWithdrawalOrder);
            }
            previous = Some(entry.request_id);
            total = total
                .checked_add(entry.amount_u128()?)
                .ok_or(EncodingError::PendingWithdrawalTotalOverflow)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, EncodingError> {
        self.validate()?;
        let count = u32::try_from(self.pending_withdrawals.len())
            .map_err(|_| EncodingError::ListTooLong)?;
        let mut out = Vec::with_capacity(127 + self.pending_withdrawals.len() * 64);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.boundary.tag());
        out.push(self.sidechain_slot);
        out.extend_from_slice(&self.parent_anchor_hash);
        out.extend_from_slice(&self.parent_anchor_height.to_be_bytes());
        out.extend_from_slice(&self.parent_anchor_timestamp.to_be_bytes());
        self.current_cursor.encode_into(&mut out);
        out.extend_from_slice(&self.parent_events_root);
        out.extend_from_slice(&count.to_be_bytes());
        for entry in &self.pending_withdrawals {
            out.extend_from_slice(&entry.request_id);
            out.extend_from_slice(&entry.amount_wei);
        }
        Ok(out)
    }

    pub fn root(&self) -> Result<Hash32, EncodingError> {
        Ok(domain_hash(
            CANDIDATE_EXECUTION_WITNESS_ROOT_DOMAIN_V2,
            &self.encode()?,
        ))
    }

    pub fn pending_withdrawals_root(&self) -> Result<Hash32, EncodingError> {
        pending_withdrawals_root(&self.pending_withdrawals)
    }

    pub fn preexisting_reserved_wei(&self) -> Result<u128, EncodingError> {
        self.validate()?;
        self.pending_withdrawals
            .iter()
            .try_fold(0_u128, |total, entry| {
                total
                    .checked_add(entry.amount_u128()?)
                    .ok_or(EncodingError::PendingWithdrawalTotalOverflow)
            })
    }
}

/// Version-2 Drivechain metadata binds the final pending-withdrawal root and
/// the exact pre-ordinary execution witness into Ethereum `extraData`.
///
/// This is a coordinated network-format upgrade. Version-1 metadata remains
/// available for historical vectors but cannot authenticate rehydration.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DrivechainMetadataV2 {
    pub slot: u8,
    pub previous_parent_height: u32,
    pub previous_parent_hash: Hash32,
    pub current_cursor: Cursor,
    pub parent_events_root: Hash32,
    pub pending_withdrawals_root: Hash32,
    pub candidate_execution_witness_root: Hash32,
}

impl DrivechainMetadataV2 {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(175);
        out.extend_from_slice(&DRIVECHAIN_METADATA_VERSION_V2.to_be_bytes());
        out.push(self.slot);
        out.extend_from_slice(&self.previous_parent_height.to_be_bytes());
        out.extend_from_slice(&self.previous_parent_hash);
        self.current_cursor.encode_into(&mut out);
        out.extend_from_slice(&self.parent_events_root);
        out.extend_from_slice(&self.pending_withdrawals_root);
        out.extend_from_slice(&self.candidate_execution_witness_root);
        out
    }

    pub fn drivechain_root(&self) -> Hash32 {
        domain_hash(DRIVECHAIN_ROOT_DOMAIN, &self.encode())
    }
}

/// Version-3 Drivechain metadata additionally commits the sole active M6ID.
/// Consensus monetary state forbids more than one nonterminal bundle, so this
/// is either one exact transaction identifier or an explicit `None`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DrivechainMetadataV3 {
    pub slot: u8,
    pub previous_parent_height: u32,
    pub previous_parent_hash: Hash32,
    pub current_cursor: Cursor,
    pub parent_events_root: Hash32,
    pub pending_withdrawals_root: Hash32,
    pub candidate_execution_witness_root: Hash32,
    pub active_m6id: Option<Hash32>,
}

impl DrivechainMetadataV3 {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(208);
        out.extend_from_slice(&DRIVECHAIN_METADATA_VERSION_V3.to_be_bytes());
        out.push(self.slot);
        out.extend_from_slice(&self.previous_parent_height.to_be_bytes());
        out.extend_from_slice(&self.previous_parent_hash);
        self.current_cursor.encode_into(&mut out);
        out.extend_from_slice(&self.parent_events_root);
        out.extend_from_slice(&self.pending_withdrawals_root);
        out.extend_from_slice(&self.candidate_execution_witness_root);
        match self.active_m6id {
            None => out.push(0),
            Some(m6id) => {
                out.push(1);
                out.extend_from_slice(&m6id);
            }
        }
        out
    }

    pub fn drivechain_root(&self) -> Hash32 {
        domain_hash(DRIVECHAIN_ROOT_DOMAIN_V3, &self.encode())
    }
}

pub fn pending_withdrawals_root(
    entries: &[PendingWithdrawalEntry],
) -> Result<Hash32, EncodingError> {
    let count = u32::try_from(entries.len()).map_err(|_| EncodingError::ListTooLong)?;
    let mut previous = None;
    let mut out = Vec::with_capacity(6 + entries.len() * 64);
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    for entry in entries {
        if previous.is_some_and(|request_id| request_id >= entry.request_id) {
            return Err(EncodingError::PendingWithdrawalOrder);
        }
        previous = Some(entry.request_id);
        entry.amount_u128()?;
        out.extend_from_slice(&entry.request_id);
        out.extend_from_slice(&entry.amount_wei);
    }
    Ok(domain_hash(PENDING_WITHDRAWALS_ROOT_DOMAIN, &out))
}

pub fn domain_hash(domain: &[u8], payload: &[u8]) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(payload);
    hasher.finalize().into()
}

fn take_array<const N: usize>(bytes: &[u8], offset: &mut usize) -> Result<[u8; N], EncodingError> {
    let end = offset.checked_add(N).ok_or(EncodingError::InvalidLength)?;
    let value = bytes
        .get(*offset..end)
        .ok_or(EncodingError::InvalidLength)?
        .try_into()
        .map_err(|_| EncodingError::InvalidLength)?;
    *offset = end;
    Ok(value)
}

fn take_u32(bytes: &[u8], offset: &mut usize) -> Result<u32, EncodingError> {
    Ok(u32::from_be_bytes(take_array(bytes, offset)?))
}

fn take_u64(bytes: &[u8], offset: &mut usize) -> Result<u64, EncodingError> {
    Ok(u64::from_be_bytes(take_array(bytes, offset)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cursor(height: u32, index: u32) -> Cursor {
        Cursor {
            parent_height: height,
            parent_hash: [height as u8; 32],
            event_index: index,
        }
    }

    #[test]
    fn deposit_encoding_is_fixed_and_domain_separated() {
        let deposit = Deposit {
            slot: 24,
            sequence: 7,
            outpoint: OutPoint {
                txid: [0x11; 32],
                vout: 3,
            },
            recipient: [0x22; 20],
            parent_atomic_amount: 50_000,
        };
        assert_eq!(deposit.encode().len(), 74);
        assert_ne!(deposit.id(), Sha256::digest(deposit.encode()).as_slice());
        assert_eq!(Deposit::decode(&deposit.encode()), Ok(deposit.clone()));
        let mut trailing = deposit.encode();
        trailing.push(0);
        assert_eq!(Deposit::decode(&trailing), Err(EncodingError::TrailingData));
    }

    #[test]
    fn empty_batch_cannot_advance_cursor() {
        let batch = ParentEventBatch {
            slot: 24,
            previous_cursor: cursor(1, 0),
            current_cursor: cursor(2, 0),
            events: vec![],
        };
        assert_eq!(batch.encode(), Err(EncodingError::EmptyBatchCursorMismatch));
    }

    #[test]
    fn event_order_is_strict() {
        let c = cursor(2, 0);
        let event = ParentEvent {
            cursor: c,
            tag: ParentEventTag::Deposit,
            payload: vec![1],
        };
        let batch = ParentEventBatch {
            slot: 24,
            previous_cursor: cursor(1, 0),
            current_cursor: c,
            events: vec![event.clone(), event],
        };
        assert_eq!(batch.encode(), Err(EncodingError::EventOrder));
    }

    fn withdrawal(index: u32) -> WithdrawalRequest {
        WithdrawalRequest {
            evm_block_number: 9,
            transaction_index: index,
            evm_tx_hash: [index as u8; 32],
            evm_log_index: 0,
            requester: [3; 20],
            parent_destination: vec![0x51],
            parent_atomic_amount: 10_000,
            max_parent_fee: 500,
        }
    }

    #[test]
    fn bundle_is_ordered_and_domain_separated() {
        let mut requests = vec![withdrawal(0), withdrawal(1)];
        requests.sort_by_key(WithdrawalRequest::ordering_key);
        let bundle = WithdrawalBundle {
            slot: 6,
            sequence: 1,
            requests,
            parent_fee: 500,
            raw_parent_transaction: vec![1, 2],
        };
        assert_ne!(bundle.id().unwrap(), bundle.requests_root().unwrap());
    }

    #[test]
    fn supply_conservation_is_exact() {
        assert!(
            SupplySnapshot {
                deposits: 100,
                successful_withdrawals: 30,
                parent_fees: 2,
                liquid: 48,
                pending: 20
            }
            .is_conserved()
        );
        assert!(
            !SupplySnapshot {
                deposits: 99,
                successful_withdrawals: 30,
                parent_fees: 2,
                liquid: 48,
                pending: 20
            }
            .is_conserved()
        );
    }

    fn witness_vector() -> CandidateExecutionWitnessV2 {
        let mut amount_wei = [0_u8; 32];
        amount_wei[16..].copy_from_slice(&10_000_000_000_u128.to_be_bytes());
        CandidateExecutionWitnessV2 {
            version: 2,
            boundary: CandidateExecutionBoundary::PostSystemPreOrdinary,
            sidechain_slot: 6,
            parent_anchor_hash: [0x11; 32],
            parent_anchor_height: 7,
            parent_anchor_timestamp: 42,
            current_cursor: Cursor {
                parent_height: 7,
                parent_hash: [0x11; 32],
                event_index: 3,
            },
            parent_events_root: [0x22; 32],
            pending_withdrawals: vec![PendingWithdrawalEntry {
                request_id: [0x44; 32],
                amount_wei,
            }],
        }
    }

    #[test]
    fn candidate_execution_witness_v2_and_metadata_v2_are_byte_exact() {
        let witness = witness_vector();



        assert_eq!(
            hex::encode(witness.encode().unwrap()),
            "00020106111111111111111111111111111111111111111111111111111111111111111100000007000000000000002a00000007111111111111111111111111111111111111111111111111111111111111111100000003222222222222222222222222222222222222222222222222222222222222222200000001444444444444444444444444444444444444444444444444444444444444444400000000000000000000000000000000000000000000000000000002540be400"
        );
        assert_eq!(
            hex::encode(witness.pending_withdrawals_root().unwrap()),
            "37b4ae47834f29a96d2177c0e5f4474bb81841f372bd09acf83f8e8f5dce7993"
        );
        assert_eq!(
            hex::encode(pending_withdrawals_root(&[]).unwrap()),
            "d4d82e62e7f04d43393548985728e3d0a00413ce79faeb82fc220f2910c5b205"
        );
        assert_eq!(
            hex::encode(witness.root().unwrap()),
            "06b1800fef1008e7484d8b6f9b8e5841a136016ce9d5b30aa5ffa4df29f85804"
        );
        let metadata = DrivechainMetadataV2 {
            slot: 6,
            previous_parent_height: 7,
            previous_parent_hash: [0x11; 32],
            current_cursor: witness.current_cursor,
            parent_events_root: [0x22; 32],
            pending_withdrawals_root: witness.pending_withdrawals_root().unwrap(),
            candidate_execution_witness_root: witness.root().unwrap(),
        };

        assert_eq!(
            hex::encode(metadata.encode()),
            "000206000000071111111111111111111111111111111111111111111111111111111111\
             111111000000071111111111111111111111111111111111111111111111111111111111\
             111111000000032222222222222222222222222222222222222222222222222222222222\
             22222237b4ae47834f29a96d2177c0e5f4474bb81841f372bd09acf83f8e8f5dce7993\
             06b1800fef1008e7484d8b6f9b8e5841a136016ce9d5b30aa5ffa4df29f85804"
                .replace([' ', '\n'], "")
        );
        assert_eq!(
            hex::encode(metadata.drivechain_root()),
            "a3080214d640a137c8f48dd37e4f976ae515d0f7e61adf3783bbdf8515ab1698"
        );
    }

    #[test]
    fn metadata_v3_commits_exactly_one_active_m6id_or_explicit_none() {
        let witness = witness_vector();
        let metadata = |active_m6id| DrivechainMetadataV3 {
            slot: 6,
            previous_parent_height: 7,
            previous_parent_hash: [0x11; 32],
            current_cursor: witness.current_cursor,
            parent_events_root: [0x22; 32],
            pending_withdrawals_root: witness.pending_withdrawals_root().unwrap(),
            candidate_execution_witness_root: witness.root().unwrap(),
            active_m6id,
        };
        let none = metadata(None);
        let active = metadata(Some([0xaa; 32]));

        assert_eq!(none.encode().len(), 176);
        assert_eq!(active.encode().len(), 208);
        assert_eq!(none.encode().last(), Some(&0));
        assert_eq!(&active.encode()[175..], &[&[1][..], &[0xaa; 32]].concat());
        assert_eq!(
            hex::encode(none.drivechain_root()),
            "e8ebba8cce09a820a2a0989fb651a3219d247b22aa6e50c6e5c8fbc0a3709a76"
        );
        assert_eq!(
            hex::encode(active.drivechain_root()),
            "81fd3733808e5ac95c06f1e0f01a5630375eb1c8ff81541ea1208440cc545908"
        );

        let mut sidecar = DrivechainBlockSidecar {
            protocol_version: 2,
            parent_anchor: [1; 32],
            drivechain_root: active.drivechain_root(),
            system_operations_root: [2; 32],
            withdrawal_root: [3; 32],
            active_m6id: Some([0xaa; 32]),
        };
        let committed = sidecar.id().unwrap();
        sidecar.active_m6id = Some([0xab; 32]);
        assert_ne!(sidecar.id().unwrap(), committed);
    }

    #[test]
    fn candidate_execution_witness_rejects_order_duplicates_and_overflow() {
        let mut witness = witness_vector();
        let mut second = witness.pending_withdrawals[0];
        second.request_id = [0x55; 32];
        witness.pending_withdrawals.push(second);
        witness.pending_withdrawals.swap(0, 1);
        assert_eq!(
            witness.validate(),
            Err(EncodingError::PendingWithdrawalOrder)
        );

        let mut witness = witness_vector();
        witness
            .pending_withdrawals
            .push(witness.pending_withdrawals[0]);
        assert_eq!(
            witness.validate(),
            Err(EncodingError::PendingWithdrawalOrder)
        );

        let maximum_multiple = u128::MAX - (u128::MAX % u128::from(WEI_PER_PARENT_ATOMIC_UNIT));
        let mut maximum_word = [0_u8; 32];
        maximum_word[16..].copy_from_slice(&maximum_multiple.to_be_bytes());
        let mut witness = witness_vector();
        witness.pending_withdrawals = vec![
            PendingWithdrawalEntry {
                request_id: [1; 32],
                amount_wei: maximum_word,
            },
            PendingWithdrawalEntry {
                request_id: [2; 32],
                amount_wei: maximum_word,
            },
        ];
        assert_eq!(
            witness.validate(),
            Err(EncodingError::PendingWithdrawalTotalOverflow)
        );

        let mut wrong_boundary = serde_json::to_value(witness_vector()).unwrap();
        wrong_boundary["boundary"] = serde_json::Value::String("post_ordinary".into());
        assert!(serde_json::from_value::<CandidateExecutionWitnessV2>(wrong_boundary).is_err());
    }
}
