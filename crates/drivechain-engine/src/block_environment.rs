//! Deterministic P0.3 block-environment derivation.
//!
//! Blob fields, parent-beacon-block-root handling, and execution requests are
//! deliberately outside this slice. Their production gates remain unresolved.

use crate::{SYSTEM_ADDRESS, WITHDRAWAL_SYSTEM_CONTRACT};
use drivechain_types::{Address20, Hash32};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const BLOCK_ENVIRONMENT_VERSION: u16 = 1;
pub const EIP1559_ELASTICITY_MULTIPLIER: u64 = 2;
pub const EIP1559_BASE_FEE_CHANGE_DENOMINATOR: u64 = 8;
const PREV_RANDAO_DOMAIN: &[u8] = b"evm-drivechain/prev-randao/v1";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ForkIdentifierV1 {
    Prague,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BlockEnvironmentProductionGatesV1 {
    pub blob_fields_resolved: bool,
    pub parent_beacon_block_root_resolved: bool,
    pub execution_requests_resolved: bool,
}

impl BlockEnvironmentProductionGatesV1 {
    pub fn all_open(self) -> bool {
        !self.blob_fields_resolved
            && !self.parent_beacon_block_root_resolved
            && !self.execution_requests_resolved
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BlockEnvironmentConfigV1 {
    pub version: u16,
    pub chain_id: u64,
    pub fork_identifier: ForkIdentifierV1,
    pub gas_limit: u64,
    pub production_gates: BlockEnvironmentProductionGatesV1,
    pub production_authorized: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BlockEnvironmentInputV1 {
    pub version: u16,
    pub authenticated_parent_hash: Hash32,
    pub authenticated_parent_height: u32,
    pub authenticated_parent_timestamp: u64,
    pub previous_evm_number: u64,
    pub previous_evm_timestamp: u64,
    pub previous_evm_gas_used: u64,
    pub previous_evm_base_fee_per_gas: u64,
    /// Permissionless producer-selected fee recipient, committed by the block.
    pub beneficiary: Address20,
    pub drivechain_root: Hash32,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NonBeaconPayloadFieldsV1 {
    /// Blob transactions remain disabled until a Drivechain data-availability
    /// rule is frozen. Prague header fields are nevertheless present and zero.
    pub blob_transactions_enabled: bool,
    pub blob_gas_used: u64,
    pub excess_blob_gas: u64,
    /// Zero makes the EIP-4788 system call a no-op. It is not represented as
    /// Ethereum beacon-chain history.
    pub parent_beacon_block_root: Hash32,
    /// EIP-7685 hash of an empty execution-request sequence: SHA256(empty).
    pub execution_requests_hash: Hash32,
    pub beacon_withdrawals_empty: bool,
    pub beacon_semantics_claimed: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BlockEnvironmentOutputV1 {
    pub version: u16,
    pub chain_id: u64,
    pub fork_identifier: ForkIdentifierV1,
    pub block_number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub beneficiary: Address20,
    pub prev_randao: Hash32,
    pub base_fee_per_gas: u64,
    /// Exact 32-byte `drivechainRoot`; no prefix, suffix, or alternate encoding.
    pub extra_data: Hash32,
    pub non_beacon_fields: NonBeaconPayloadFieldsV1,
    pub production_gates: BlockEnvironmentProductionGatesV1,
    pub production_authorized: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransactionTypeV1 {
    LegacyUnprotected,
    LegacyEip155,
    AccessList,
    DynamicFee,
    Blob,
    SetCode,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TransactionValidationInputV1 {
    pub transaction_type: TransactionTypeV1,
    pub chain_id: Option<u64>,
    pub sender: Address20,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionItemKindV1 {
    OrdinaryTransaction,
    PortalWithdrawalTransaction,
    DepositSystemOperation,
    BundleSettlementSystemOperation,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptVisibilityV1 {
    EthereumReceipt,
    SidecarOnly,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum BlockEnvironmentError {
    #[error("unsupported block-environment version {0}")]
    UnsupportedVersion(u16),
    #[error("block-environment configuration is invalid")]
    InvalidConfig,
    #[error("gas used exceeds the frozen block gas limit")]
    GasUsedExceedsLimit,
    #[error("next EVM block number overflows")]
    BlockNumberOverflow,
    #[error("next EVM timestamp overflows")]
    TimestampOverflow,
    #[error("EIP-1559 arithmetic overflows")]
    BaseFeeArithmeticOverflow,
    #[error("EIP-1559 result does not fit the required u64 output")]
    BaseFeeOutputOverflow,
    #[error("beneficiary is reserved for Drivechain system semantics")]
    ReservedBeneficiary,
    #[error("reserved semantic system sender cannot sign an ordinary transaction")]
    ReservedSystemSender,
    #[error("unprotected legacy transactions are disabled")]
    UnprotectedLegacyTransaction,
    #[error("transaction chain ID does not match this Drivechain")]
    WrongTransactionChainId,
    #[error("blob transactions are disabled until blob data availability is resolved")]
    BlobTransactionsDeferred,
    #[error("out-of-slice production fields were marked resolved")]
    OutOfSliceProductionClaim,
}

pub fn derive_block_environment(
    config: BlockEnvironmentConfigV1,
    input: BlockEnvironmentInputV1,
) -> Result<BlockEnvironmentOutputV1, BlockEnvironmentError> {
    validate_config(config)?;
    if input.version != BLOCK_ENVIRONMENT_VERSION {
        return Err(BlockEnvironmentError::UnsupportedVersion(input.version));
    }
    if input.previous_evm_gas_used > config.gas_limit {
        return Err(BlockEnvironmentError::GasUsedExceedsLimit);
    }
    if matches!(
        input.beneficiary,
        SYSTEM_ADDRESS | WITHDRAWAL_SYSTEM_CONTRACT
    ) {
        return Err(BlockEnvironmentError::ReservedBeneficiary);
    }
    let block_number = input
        .previous_evm_number
        .checked_add(1)
        .ok_or(BlockEnvironmentError::BlockNumberOverflow)?;
    let minimum_timestamp = input
        .previous_evm_timestamp
        .checked_add(1)
        .ok_or(BlockEnvironmentError::TimestampOverflow)?;
    let timestamp = input.authenticated_parent_timestamp.max(minimum_timestamp);
    let base_fee_per_gas = next_base_fee_per_gas(
        input.previous_evm_base_fee_per_gas,
        input.previous_evm_gas_used,
        config.gas_limit,
    )?;
    Ok(BlockEnvironmentOutputV1 {
        version: BLOCK_ENVIRONMENT_VERSION,
        chain_id: config.chain_id,
        fork_identifier: config.fork_identifier,
        block_number,
        timestamp,
        gas_limit: config.gas_limit,
        beneficiary: input.beneficiary,
        prev_randao: parent_prev_randao(
            input.authenticated_parent_hash,
            input.authenticated_parent_height,
        ),
        base_fee_per_gas,
        extra_data: input.drivechain_root,
        non_beacon_fields: non_beacon_payload_fields(),
        production_gates: config.production_gates,
        production_authorized: false,
    })
}

pub fn non_beacon_payload_fields() -> NonBeaconPayloadFieldsV1 {
    NonBeaconPayloadFieldsV1 {
        blob_transactions_enabled: false,
        blob_gas_used: 0,
        excess_blob_gas: 0,
        parent_beacon_block_root: [0; 32],
        execution_requests_hash: Sha256::digest([]).into(),
        beacon_withdrawals_empty: true,
        beacon_semantics_claimed: false,
    }
}

pub fn validate_transaction_policy(
    chain_id: u64,
    input: TransactionValidationInputV1,
) -> Result<(), BlockEnvironmentError> {
    if input.sender == SYSTEM_ADDRESS {
        return Err(BlockEnvironmentError::ReservedSystemSender);
    }
    match input.transaction_type {
        TransactionTypeV1::LegacyUnprotected => {
            return Err(BlockEnvironmentError::UnprotectedLegacyTransaction);
        }
        TransactionTypeV1::LegacyEip155
        | TransactionTypeV1::AccessList
        | TransactionTypeV1::DynamicFee
        | TransactionTypeV1::Blob
        | TransactionTypeV1::SetCode => {
            if input.chain_id != Some(chain_id) {
                return Err(BlockEnvironmentError::WrongTransactionChainId);
            }
        }
    }
    if input.transaction_type == TransactionTypeV1::Blob {
        return Err(BlockEnvironmentError::BlobTransactionsDeferred);
    }
    Ok(())
}

pub fn receipt_visibility(item: ExecutionItemKindV1) -> ReceiptVisibilityV1 {
    match item {
        ExecutionItemKindV1::OrdinaryTransaction
        | ExecutionItemKindV1::PortalWithdrawalTransaction => ReceiptVisibilityV1::EthereumReceipt,
        ExecutionItemKindV1::DepositSystemOperation
        | ExecutionItemKindV1::BundleSettlementSystemOperation => ReceiptVisibilityV1::SidecarOnly,
    }
}

pub fn parent_prev_randao(parent_hash: Hash32, parent_height: u32) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update(PREV_RANDAO_DOMAIN);
    hasher.update(parent_hash);
    hasher.update(parent_height.to_be_bytes());
    hasher.finalize().into()
}

pub fn next_base_fee_per_gas(
    parent_base_fee_per_gas: u64,
    parent_gas_used: u64,
    frozen_gas_limit: u64,
) -> Result<u64, BlockEnvironmentError> {
    if frozen_gas_limit < EIP1559_ELASTICITY_MULTIPLIER {
        return Err(BlockEnvironmentError::InvalidConfig);
    }
    if parent_gas_used > frozen_gas_limit {
        return Err(BlockEnvironmentError::GasUsedExceedsLimit);
    }
    let gas_target = frozen_gas_limit / EIP1559_ELASTICITY_MULTIPLIER;
    if parent_gas_used == gas_target {
        return Ok(parent_base_fee_per_gas);
    }
    let base_fee = u128::from(parent_base_fee_per_gas);
    let gas_target = u128::from(gas_target);
    let gas_delta = if parent_gas_used > frozen_gas_limit / EIP1559_ELASTICITY_MULTIPLIER {
        u128::from(parent_gas_used - frozen_gas_limit / EIP1559_ELASTICITY_MULTIPLIER)
    } else {
        u128::from(frozen_gas_limit / EIP1559_ELASTICITY_MULTIPLIER - parent_gas_used)
    };
    let fee_delta = base_fee
        .checked_mul(gas_delta)
        .ok_or(BlockEnvironmentError::BaseFeeArithmeticOverflow)?
        .checked_div(gas_target)
        .ok_or(BlockEnvironmentError::InvalidConfig)?
        .checked_div(u128::from(EIP1559_BASE_FEE_CHANGE_DENOMINATOR))
        .ok_or(BlockEnvironmentError::InvalidConfig)?;
    let next = if parent_gas_used > frozen_gas_limit / EIP1559_ELASTICITY_MULTIPLIER {
        base_fee
            .checked_add(fee_delta.max(1))
            .ok_or(BlockEnvironmentError::BaseFeeArithmeticOverflow)?
    } else {
        base_fee
            .checked_sub(fee_delta)
            .ok_or(BlockEnvironmentError::BaseFeeArithmeticOverflow)?
    };
    u64::try_from(next).map_err(|_| BlockEnvironmentError::BaseFeeOutputOverflow)
}

fn validate_config(config: BlockEnvironmentConfigV1) -> Result<(), BlockEnvironmentError> {
    if config.version != BLOCK_ENVIRONMENT_VERSION {
        return Err(BlockEnvironmentError::UnsupportedVersion(config.version));
    }
    if config.chain_id == 0 || config.gas_limit < EIP1559_ELASTICITY_MULTIPLIER {
        return Err(BlockEnvironmentError::InvalidConfig);
    }
    if !config.production_gates.all_open() || config.production_authorized {
        return Err(BlockEnvironmentError::OutOfSliceProductionClaim);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE_GWEI: u64 = 1_000_000_000;
    const GAS_LIMIT: u64 = 30_000_000;

    fn config() -> BlockEnvironmentConfigV1 {
        BlockEnvironmentConfigV1 {
            version: 1,
            chain_id: 1_337,
            fork_identifier: ForkIdentifierV1::Prague,
            gas_limit: GAS_LIMIT,
            production_gates: BlockEnvironmentProductionGatesV1::default(),
            production_authorized: false,
        }
    }

    fn input() -> BlockEnvironmentInputV1 {
        BlockEnvironmentInputV1 {
            version: 1,
            authenticated_parent_hash: [0x11; 32],
            authenticated_parent_height: 42,
            authenticated_parent_timestamp: 1_750_000_100,
            previous_evm_number: 7,
            previous_evm_timestamp: 1_750_000_099,
            previous_evm_gas_used: GAS_LIMIT / 2,
            previous_evm_base_fee_per_gas: ONE_GWEI,
            beneficiary: [0x22; 20],
            drivechain_root: [0x33; 32],
        }
    }

    #[test]
    fn exact_positive_vector() {
        let output = derive_block_environment(config(), input()).unwrap();
        assert_eq!(output.version, 1);
        assert_eq!(output.chain_id, 1_337);
        assert_eq!(output.fork_identifier, ForkIdentifierV1::Prague);
        assert_eq!(output.block_number, 8);
        assert_eq!(output.timestamp, 1_750_000_100);
        assert_eq!(output.gas_limit, GAS_LIMIT);
        assert_eq!(output.beneficiary, [0x22; 20]);
        assert_eq!(
            output.prev_randao,
            [
                0x60, 0xab, 0x18, 0xa6, 0x8a, 0x79, 0x3b, 0x9d, 0xbd, 0x64, 0xdf, 0x71, 0xbe, 0x69,
                0xdb, 0xcd, 0x17, 0x61, 0x3b, 0xb5, 0x15, 0x2f, 0x3f, 0x7d, 0x15, 0xa2, 0x12, 0xa5,
                0xf3, 0x5e, 0x4e, 0x89,
            ]
        );
        assert_eq!(output.base_fee_per_gas, ONE_GWEI);
        assert_eq!(output.extra_data, [0x33; 32]);
        assert_eq!(
            output.non_beacon_fields.execution_requests_hash,
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );
        assert_eq!(output.non_beacon_fields.blob_gas_used, 0);
        assert_eq!(output.non_beacon_fields.excess_blob_gas, 0);
        assert_eq!(output.non_beacon_fields.parent_beacon_block_root, [0; 32]);
        assert!(output.non_beacon_fields.beacon_withdrawals_empty);
        assert!(!output.non_beacon_fields.blob_transactions_enabled);
        assert!(!output.non_beacon_fields.beacon_semantics_claimed);
        assert!(output.production_gates.all_open());
        assert!(!output.production_authorized);
    }

    #[test]
    fn timestamp_uses_authenticated_parent_or_monotonic_successor() {
        let mut parent_wins = input();
        parent_wins.authenticated_parent_timestamp = 1_750_000_200;
        assert_eq!(
            derive_block_environment(config(), parent_wins)
                .unwrap()
                .timestamp,
            1_750_000_200
        );
        let mut evm_wins = input();
        evm_wins.authenticated_parent_timestamp = 1_750_000_000;
        assert_eq!(
            derive_block_environment(config(), evm_wins)
                .unwrap()
                .timestamp,
            1_750_000_100
        );
    }

    #[test]
    fn base_fee_up_down_target_and_minimum_increase_are_exact() {
        assert_eq!(
            next_base_fee_per_gas(ONE_GWEI, GAS_LIMIT, GAS_LIMIT),
            Ok(1_125_000_000)
        );
        assert_eq!(
            next_base_fee_per_gas(ONE_GWEI, 0, GAS_LIMIT),
            Ok(875_000_000)
        );
        assert_eq!(
            next_base_fee_per_gas(ONE_GWEI, GAS_LIMIT / 2, GAS_LIMIT),
            Ok(ONE_GWEI)
        );
        assert_eq!(
            next_base_fee_per_gas(1, GAS_LIMIT / 2 + 1, GAS_LIMIT),
            Ok(2)
        );
    }

    #[test]
    fn missing_and_invalid_timestamps_fail_typed_json_decode() {
        let value = serde_json::to_value(input()).unwrap();
        for invalid in [
            None,
            Some(serde_json::json!(-1)),
            Some(serde_json::json!(1.5)),
        ] {
            let mut value = value.clone();
            let object = value.as_object_mut().unwrap();
            match invalid {
                None => {
                    object.remove("authenticated_parent_timestamp");
                }
                Some(invalid) => {
                    object.insert("authenticated_parent_timestamp".into(), invalid);
                }
            }
            assert!(serde_json::from_value::<BlockEnvironmentInputV1>(value).is_err());
        }
        let overflow = serde_json::to_string(&input()).unwrap().replace(
            "\"authenticated_parent_timestamp\":1750000100",
            "\"authenticated_parent_timestamp\":18446744073709551616",
        );
        assert!(serde_json::from_str::<BlockEnvironmentInputV1>(&overflow).is_err());
    }

    #[test]
    fn overflows_and_out_of_slice_claims_fail_closed() {
        let mut number = input();
        number.previous_evm_number = u64::MAX;
        assert_eq!(
            derive_block_environment(config(), number),
            Err(BlockEnvironmentError::BlockNumberOverflow)
        );
        let mut timestamp = input();
        timestamp.previous_evm_timestamp = u64::MAX;
        assert_eq!(
            derive_block_environment(config(), timestamp),
            Err(BlockEnvironmentError::TimestampOverflow)
        );
        assert_eq!(
            next_base_fee_per_gas(u64::MAX, GAS_LIMIT, GAS_LIMIT),
            Err(BlockEnvironmentError::BaseFeeOutputOverflow)
        );
        let mut production = config();
        production.production_gates.blob_fields_resolved = true;
        assert_eq!(
            derive_block_environment(production, input()),
            Err(BlockEnvironmentError::OutOfSliceProductionClaim)
        );
    }

    #[test]
    fn mutations_change_only_the_committed_environment_fields() {
        let original = derive_block_environment(config(), input()).unwrap();
        let mut parent = input();
        parent.authenticated_parent_hash[0] ^= 1;
        let parent = derive_block_environment(config(), parent).unwrap();
        assert_ne!(parent.prev_randao, original.prev_randao);
        assert_eq!(parent.extra_data, original.extra_data);

        let mut root = input();
        root.drivechain_root[0] ^= 1;
        let root = derive_block_environment(config(), root).unwrap();
        assert_eq!(root.prev_randao, original.prev_randao);
        assert_ne!(root.extra_data, original.extra_data);

        let mut version = input();
        version.version = 2;
        assert_eq!(
            derive_block_environment(config(), version),
            Err(BlockEnvironmentError::UnsupportedVersion(2))
        );
    }

    #[test]
    fn beneficiary_is_producer_selected_but_reserved_addresses_are_rejected() {
        let original = derive_block_environment(config(), input()).unwrap();
        let mut alternate = input();
        alternate.beneficiary = [0x44; 20];
        let alternate = derive_block_environment(config(), alternate).unwrap();
        assert_eq!(original.beneficiary, [0x22; 20]);
        assert_eq!(alternate.beneficiary, [0x44; 20]);
        assert_eq!(original.prev_randao, alternate.prev_randao);

        for beneficiary in [SYSTEM_ADDRESS, WITHDRAWAL_SYSTEM_CONTRACT] {
            let mut reserved = input();
            reserved.beneficiary = beneficiary;
            assert_eq!(
                derive_block_environment(config(), reserved),
                Err(BlockEnvironmentError::ReservedBeneficiary)
            );
        }
    }

    #[test]
    fn transaction_policy_preserves_standard_types_without_replay_or_system_privilege() {
        for transaction_type in [
            TransactionTypeV1::LegacyEip155,
            TransactionTypeV1::AccessList,
            TransactionTypeV1::DynamicFee,
            TransactionTypeV1::SetCode,
        ] {
            assert_eq!(
                validate_transaction_policy(
                    1_337,
                    TransactionValidationInputV1 {
                        transaction_type,
                        chain_id: Some(1_337),
                        sender: [0x11; 20],
                    }
                ),
                Ok(())
            );
        }
        assert_eq!(
            validate_transaction_policy(
                1_337,
                TransactionValidationInputV1 {
                    transaction_type: TransactionTypeV1::LegacyUnprotected,
                    chain_id: None,
                    sender: [0x11; 20],
                }
            ),
            Err(BlockEnvironmentError::UnprotectedLegacyTransaction)
        );
        assert_eq!(
            validate_transaction_policy(
                1_337,
                TransactionValidationInputV1 {
                    transaction_type: TransactionTypeV1::DynamicFee,
                    chain_id: Some(1),
                    sender: [0x11; 20],
                }
            ),
            Err(BlockEnvironmentError::WrongTransactionChainId)
        );
        assert_eq!(
            validate_transaction_policy(
                1_337,
                TransactionValidationInputV1 {
                    transaction_type: TransactionTypeV1::DynamicFee,
                    chain_id: Some(1_337),
                    sender: SYSTEM_ADDRESS,
                }
            ),
            Err(BlockEnvironmentError::ReservedSystemSender)
        );
        assert_eq!(
            validate_transaction_policy(
                1_337,
                TransactionValidationInputV1 {
                    transaction_type: TransactionTypeV1::Blob,
                    chain_id: Some(1_337),
                    sender: [0x11; 20],
                }
            ),
            Err(BlockEnvironmentError::BlobTransactionsDeferred)
        );
    }

    #[test]
    fn receipts_exist_only_for_ordinary_evm_transactions() {
        assert_eq!(
            receipt_visibility(ExecutionItemKindV1::OrdinaryTransaction),
            ReceiptVisibilityV1::EthereumReceipt
        );
        assert_eq!(
            receipt_visibility(ExecutionItemKindV1::PortalWithdrawalTransaction),
            ReceiptVisibilityV1::EthereumReceipt
        );
        assert_eq!(
            receipt_visibility(ExecutionItemKindV1::DepositSystemOperation),
            ReceiptVisibilityV1::SidecarOnly
        );
        assert_eq!(
            receipt_visibility(ExecutionItemKindV1::BundleSettlementSystemOperation),
            ReceiptVisibilityV1::SidecarOnly
        );
    }

    #[test]
    fn base_fee_is_monotonic_in_parent_gas_used_for_bounded_vectors() {
        for base_fee in [0, 1, 7, ONE_GWEI, u64::MAX / 2] {
            let mut previous = 0;
            for gas_used in 0..=100 {
                let next = next_base_fee_per_gas(base_fee, gas_used, 100).unwrap();
                assert!(next >= previous, "base_fee={base_fee} gas_used={gas_used}");
                previous = next;
            }
        }
    }

    #[test]
    fn config_input_and_output_round_trip_exactly() {
        let config = config();
        let input = input();
        let output = derive_block_environment(config, input).unwrap();
        assert_eq!(
            serde_json::from_slice::<BlockEnvironmentConfigV1>(
                &serde_json::to_vec(&config).unwrap()
            )
            .unwrap(),
            config
        );
        assert_eq!(
            serde_json::from_slice::<BlockEnvironmentInputV1>(&serde_json::to_vec(&input).unwrap())
                .unwrap(),
            input
        );
        assert_eq!(
            serde_json::from_slice::<BlockEnvironmentOutputV1>(
                &serde_json::to_vec(&output).unwrap()
            )
            .unwrap(),
            output
        );
    }
}
