//! Canonical construction of the blinded BIP300 withdrawal transaction.

use drivechain_types::Hash32;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Frozen V0.1 withdrawal-selection limit.
pub const MAX_M6_PAYOUTS: usize = 4096;
/// Parent consensus script-size limit applied before constructing a bundle.
pub const MAX_PAYOUT_SCRIPT_BYTES: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlindedM6 {
    pub raw_transaction: Vec<u8>,
    /// Conventional displayed transaction id (reverse of SHA256d bytes).
    pub m6id: Hash32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct M6Payout<'a> {
    pub value_parent_atomic: u64,
    pub script_pubkey: &'a [u8],
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum M6Error {
    #[error("withdrawal bundle must contain at least one payout")]
    EmptyPayouts,
    #[error("withdrawal bundle contains {count} payouts, exceeding the limit of {max}")]
    TooManyPayouts { count: usize, max: usize },
    #[error("withdrawal payout must be non-zero and fit signed parent money range")]
    InvalidPayout,
    #[error("aggregate withdrawal payout exceeds signed parent money range")]
    AggregatePayoutOverflow,
    #[error("payout script must not be empty")]
    EmptyPayoutScript,
    #[error("payout script contains {length} bytes, exceeding the limit of {max}")]
    ScriptTooLarge { length: usize, max: usize },
}

/// Backward-compatible one-output constructor.
pub fn construct_blinded_m6(
    fee_parent_atomic: u64,
    payout_parent_atomic: u64,
    payout_script: &[u8],
) -> Result<BlindedM6, M6Error> {
    construct_blinded_m6_outputs(
        fee_parent_atomic,
        &[M6Payout {
            value_parent_atomic: payout_parent_atomic,
            script_pubkey: payout_script,
        }],
    )
}

/// Construct the exact blinded transaction consumed by the stock enforcer.
///
/// Output zero is the zero-valued fee commitment. Payouts follow in the caller's
/// deterministic withdrawal-selection order; this function never sorts them.
pub fn construct_blinded_m6_outputs(
    fee_parent_atomic: u64,
    payouts: &[M6Payout<'_>],
) -> Result<BlindedM6, M6Error> {
    if payouts.is_empty() {
        return Err(M6Error::EmptyPayouts);
    }
    if payouts.len() > MAX_M6_PAYOUTS {
        return Err(M6Error::TooManyPayouts {
            count: payouts.len(),
            max: MAX_M6_PAYOUTS,
        });
    }
    let mut aggregate_payout = 0_u64;
    for payout in payouts {
        if payout.value_parent_atomic == 0 || payout.value_parent_atomic > i64::MAX as u64 {
            return Err(M6Error::InvalidPayout);
        }
        if payout.script_pubkey.is_empty() {
            return Err(M6Error::EmptyPayoutScript);
        }
        if payout.script_pubkey.len() > MAX_PAYOUT_SCRIPT_BYTES {
            return Err(M6Error::ScriptTooLarge {
                length: payout.script_pubkey.len(),
                max: MAX_PAYOUT_SCRIPT_BYTES,
            });
        }
        aggregate_payout = aggregate_payout
            .checked_add(payout.value_parent_atomic)
            .filter(|total| *total <= i64::MAX as u64)
            .ok_or(M6Error::AggregatePayoutOverflow)?;
    }

    let mut fee_script = vec![0x6a, 0x08];
    fee_script.extend_from_slice(&fee_parent_atomic.to_be_bytes());
    let mut raw = 2_u32.to_le_bytes().to_vec();
    raw.push(0); // blinded transaction has no inputs
    compact_size(
        &mut raw,
        u64::try_from(payouts.len() + 1).expect("bounded payout count fits u64"),
    );
    append_output(&mut raw, 0, &fee_script);
    for payout in payouts {
        append_output(&mut raw, payout.value_parent_atomic, payout.script_pubkey);
    }
    raw.extend_from_slice(&0_u32.to_le_bytes());
    let m6id = transaction_id(&raw);
    Ok(BlindedM6 {
        raw_transaction: raw,
        m6id,
    })
}

pub fn transaction_id(raw_transaction: &[u8]) -> Hash32 {
    let first = Sha256::digest(raw_transaction);
    let mut displayed: Hash32 = Sha256::digest(first).into();
    displayed.reverse();
    displayed
}

fn append_output(out: &mut Vec<u8>, value: u64, script: &[u8]) {
    out.extend_from_slice(&value.to_le_bytes());
    compact_size(out, script.len() as u64);
    out.extend_from_slice(script);
}

fn compact_size(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=252 => out.push(value as u8),
        253..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_live_python_vector_byte_for_byte() {
        let result = construct_blinded_m6(1000, 50_000, &[0x51]).unwrap();
        assert_eq!(
            hex::encode(result.raw_transaction),
            "02000000000200000000000000000a6a0800000000000003e850c3000000000000015100000000"
        );
        assert_eq!(
            hex::encode(result.m6id),
            "2d0d8e2f75a5c48f387243dea0d4c24e7bb28fcd760695d4053f78a652f6b958"
        );
    }
    #[test]
    fn rejects_zero_payout() {
        assert_eq!(
            construct_blinded_m6(1, 0, &[0x51]),
            Err(M6Error::InvalidPayout)
        );
    }

    #[test]
    fn matches_multi_output_stock_enforcer_shape_byte_for_byte() {
        let payouts = [
            M6Payout {
                value_parent_atomic: 50_000,
                script_pubkey: &[0x51],
            },
            M6Payout {
                value_parent_atomic: 70_000,
                script_pubkey: &[0x51, 0x51],
            },
        ];
        let result = construct_blinded_m6_outputs(1000, &payouts).unwrap();
        assert_eq!(
            hex::encode(result.raw_transaction),
            "02000000000300000000000000000a6a0800000000000003e850c30000000000000151701101000000000002515100000000"
        );
        assert_eq!(
            hex::encode(result.m6id),
            "ebfb4fc32cb58c222f92f0b4e3ec05f76102ad2919418a4843a8cf9691217ae6"
        );
    }

    #[test]
    fn payout_order_is_consensus_significant() {
        let first = M6Payout {
            value_parent_atomic: 1,
            script_pubkey: &[0x51],
        };
        let second = M6Payout {
            value_parent_atomic: 2,
            script_pubkey: &[0x52],
        };
        let ordered = construct_blinded_m6_outputs(3, &[first, second]).unwrap();
        let reversed = construct_blinded_m6_outputs(3, &[second, first]).unwrap();
        assert_ne!(ordered.raw_transaction, reversed.raw_transaction);
        assert_ne!(ordered.m6id, reversed.m6id);
    }

    #[test]
    fn rejects_empty_and_excessive_payout_sets() {
        assert_eq!(
            construct_blinded_m6_outputs(1, &[]),
            Err(M6Error::EmptyPayouts)
        );
        let payout = M6Payout {
            value_parent_atomic: 1,
            script_pubkey: &[0x51],
        };
        let excessive = vec![payout; MAX_M6_PAYOUTS + 1];
        assert_eq!(
            construct_blinded_m6_outputs(1, &excessive),
            Err(M6Error::TooManyPayouts {
                count: MAX_M6_PAYOUTS + 1,
                max: MAX_M6_PAYOUTS,
            })
        );
    }

    #[test]
    fn rejects_invalid_scripts_and_aggregate_overflow() {
        assert_eq!(
            construct_blinded_m6_outputs(
                1,
                &[M6Payout {
                    value_parent_atomic: 1,
                    script_pubkey: &[],
                }]
            ),
            Err(M6Error::EmptyPayoutScript)
        );
        let oversized = vec![0x51; MAX_PAYOUT_SCRIPT_BYTES + 1];
        assert_eq!(
            construct_blinded_m6_outputs(
                1,
                &[M6Payout {
                    value_parent_atomic: 1,
                    script_pubkey: &oversized,
                }]
            ),
            Err(M6Error::ScriptTooLarge {
                length: MAX_PAYOUT_SCRIPT_BYTES + 1,
                max: MAX_PAYOUT_SCRIPT_BYTES,
            })
        );
        assert_eq!(
            construct_blinded_m6_outputs(
                1,
                &[
                    M6Payout {
                        value_parent_atomic: i64::MAX as u64,
                        script_pubkey: &[0x51],
                    },
                    M6Payout {
                        value_parent_atomic: 1,
                        script_pubkey: &[0x52],
                    },
                ]
            ),
            Err(M6Error::AggregatePayoutOverflow)
        );
    }

    #[test]
    fn output_count_uses_compact_size_at_boundary() {
        let payout = M6Payout {
            value_parent_atomic: 1,
            script_pubkey: &[0x51],
        };
        let payouts = vec![payout; 252];
        let result = construct_blinded_m6_outputs(1, &payouts).unwrap();
        // Version and empty-input count occupy five bytes. The 253 total
        // outputs are then encoded canonically as fd fd00.
        assert_eq!(&result.raw_transaction[5..8], &[0xfd, 0xfd, 0x00]);
    }
}
