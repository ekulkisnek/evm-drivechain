#![forbid(unsafe_code)]

use std::cmp::Ordering;

use drivechain_types::{Hash32, OutPoint, ParentEvent};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod grpc;
pub mod parent_rpc;

pub const ADAPTER_PROTOCOL_VERSION: u16 = 1;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Identity {
    pub protocol_version: u16,
    pub network: String,
    pub parent_genesis: Hash32,
    pub slot: u8,
    pub proposal_hash: Hash32,
    pub activation_height: u32,
    pub capabilities: Capabilities,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct Capabilities {
    pub historical_ranges: bool,
    pub connect_disconnect_stream: bool,
    pub bmm_lookup: bool,
    pub ctip_lookup: bool,
    pub bundle_details: bool,
    pub bmm_submission: bool,
    pub bundle_broadcast: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ParentAnchor {
    pub hash: Hash32,
    pub previous_hash: Hash32,
    pub height: u32,
    /// Independently authenticated Unix timestamp in whole seconds.
    pub timestamp: u64,
    /// Parent `chainwork` encoded as a little-endian unsigned 256-bit value.
    ///
    /// This is sourced from the parent JSON-RPC node. It is deliberately not
    /// the stock enforcer's per-block `work` field.
    pub cumulative_work: Hash32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EventBlock {
    pub anchor: ParentAnchor,
    pub bmm_commitment: Option<Hash32>,
    pub events: Vec<ParentEvent>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct AuthenticatedRange {
    pub blocks: Vec<EventBlock>,
    /// Exact serialized `GetBlockInfoResponse` returned by the enforcer.
    pub raw_response: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedHistory {
    /// Requested block followed by its ancestors, normalized oldest-first.
    pub blocks: Vec<EventBlock>,
    /// Exact serialized `GetBlockInfoResponse` returned by the enforcer.
    pub raw_response: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedBmmCommitment {
    pub commitment: Option<Hash32>,
    /// Exact serialized `GetBmmHStarCommitmentResponse`.
    pub raw_response: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedCtip {
    pub ctip: Option<Ctip>,
    /// Exact serialized `GetCtipResponse`.
    pub raw_response: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum ParentStreamEvent {
    Connect {
        block: EventBlock,
        raw_response: Vec<u8>,
    },
    Disconnect {
        hash: Hash32,
        raw_response: Vec<u8>,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Ctip {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub sequence: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ExpectedIdentity {
    pub parent_genesis: Hash32,
    pub slot: u8,
    pub proposal_hash: Hash32,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AdapterError {
    #[error("unsupported adapter protocol")]
    Protocol,
    #[error("parent network identity mismatch")]
    Identity,
    #[error("required stock-enforcer capability is unavailable")]
    Capability,
    #[error("parent range is discontinuous")]
    DiscontinuousRange,
    #[error("parent/enforcer canonical tips disagree")]
    TipDisagreement,
    #[error("submission was rejected")]
    Submission,
    #[error("temporary upstream unavailability")]
    Unavailable,
    #[error("malformed or incomplete upstream response")]
    Malformed,
}

pub trait EnforcerAdapter {
    fn get_identity(&self) -> Result<Identity, AdapterError>;
    fn get_canonical_tip(&self) -> Result<ParentAnchor, AdapterError>;
    fn get_events_range(
        &self,
        start_exclusive: Hash32,
        end_inclusive: Hash32,
        limit: u32,
    ) -> Result<Vec<EventBlock>, AdapterError>;
    fn get_bmm_commitment(&self, parent_hash: Hash32) -> Result<Option<Hash32>, AdapterError>;
    fn get_ctip(&self) -> Result<Option<Ctip>, AdapterError>;
    fn submit_bmm_bid(
        &self,
        candidate_hash: Hash32,
        side_height: u32,
        value_sats: u64,
        previous: Hash32,
    ) -> Result<Hash32, AdapterError>;
    fn broadcast_bundle(&self, raw_parent_transaction: &[u8]) -> Result<(), AdapterError>;
}

/// Minimal independently sourced parent-node view. Implementations may use the
/// parent's authenticated JSON-RPC transport; consensus code depends only on
/// these exact facts and never on wallet or log output.
pub trait ParentChainView {
    fn genesis_hash(&self) -> Result<Hash32, AdapterError>;
    fn canonical_anchor(&self, height: u32) -> Result<ParentAnchor, AdapterError>;
}

/// Compares authenticated parent cumulative work as an unsigned little-endian
/// 256-bit integer. `Hash32`'s derived byte ordering is not numerically valid
/// for this field.
pub fn compare_cumulative_work(left: &Hash32, right: &Hash32) -> Ordering {
    left.iter().rev().cmp(right.iter().rev())
}

pub fn cross_check_parent<V: ParentChainView>(
    view: &V,
    expected_genesis: Hash32,
    enforcer_anchor: ParentAnchor,
) -> Result<(), AdapterError> {
    verified_parent_anchor(view, expected_genesis, enforcer_anchor).map(|_| ())
}

/// Verify the enforcer's canonical header identity and return the independently
/// authenticated parent anchor. The stock enforcer currently documents its
/// `work` field as total work but emits per-block work, so it must not be used
/// as cumulative fork-choice weight.
pub fn verified_parent_anchor<V: ParentChainView>(
    view: &V,
    expected_genesis: Hash32,
    enforcer_anchor: ParentAnchor,
) -> Result<ParentAnchor, AdapterError> {
    if view.genesis_hash()? != expected_genesis {
        return Err(AdapterError::Identity);
    }
    let parent_anchor = view.canonical_anchor(enforcer_anchor.height)?;
    if parent_anchor.hash != enforcer_anchor.hash
        || parent_anchor.previous_hash != enforcer_anchor.previous_hash
        || parent_anchor.height != enforcer_anchor.height
        || parent_anchor.timestamp != enforcer_anchor.timestamp
    {
        return Err(AdapterError::TipDisagreement);
    }
    Ok(parent_anchor)
}

pub fn validate_identity(
    actual: &Identity,
    expected: ExpectedIdentity,
    require_submissions: bool,
) -> Result<(), AdapterError> {
    if actual.protocol_version != ADAPTER_PROTOCOL_VERSION {
        return Err(AdapterError::Protocol);
    }
    if actual.parent_genesis != expected.parent_genesis
        || actual.slot != expected.slot
        || actual.proposal_hash != expected.proposal_hash
    {
        return Err(AdapterError::Identity);
    }
    let base = actual.capabilities.historical_ranges
        && actual.capabilities.connect_disconnect_stream
        && actual.capabilities.bmm_lookup
        && actual.capabilities.ctip_lookup;
    let submit = !require_submissions
        || (actual.capabilities.bmm_submission && actual.capabilities.bundle_broadcast);
    if !base || !submit {
        return Err(AdapterError::Capability);
    }
    Ok(())
}

pub fn validate_range(
    blocks: &[EventBlock],
    start_exclusive: Hash32,
    end_inclusive: Hash32,
) -> Result<(), AdapterError> {
    let mut previous = start_exclusive;
    for block in blocks {
        if block.anchor.previous_hash != previous {
            return Err(AdapterError::DiscontinuousRange);
        }
        previous = block.anchor.hash;
    }
    if previous != end_inclusive {
        return Err(AdapterError::DiscontinuousRange);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cumulative_work_comparison_is_little_endian_numeric() {
        let mut lower = [0_u8; 32];
        lower[0] = 0xff;
        let mut higher = [0_u8; 32];
        higher[1] = 1;
        assert_eq!(
            compare_cumulative_work(&higher, &lower),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_cumulative_work(&lower, &higher),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_cumulative_work(&higher, &higher),
            std::cmp::Ordering::Equal
        );
    }

    #[test]
    fn missing_history_fails_closed() {
        let identity = Identity {
            protocol_version: 1,
            network: "signet".into(),
            parent_genesis: [1; 32],
            slot: 6,
            proposal_hash: [2; 32],
            activation_height: 7,
            capabilities: Capabilities {
                bmm_lookup: true,
                ctip_lookup: true,
                connect_disconnect_stream: true,
                ..Default::default()
            },
        };
        assert_eq!(
            validate_identity(
                &identity,
                ExpectedIdentity {
                    parent_genesis: [1; 32],
                    slot: 6,
                    proposal_hash: [2; 32]
                },
                false
            ),
            Err(AdapterError::Capability)
        );
    }

    #[test]
    fn gaps_and_wrong_end_are_rejected() {
        let anchor = ParentAnchor {
            hash: [2; 32],
            previous_hash: [1; 32],
            height: 2,
            timestamp: 2,
            cumulative_work: [3; 32],
        };
        assert_eq!(
            validate_range(
                &[EventBlock {
                    anchor,
                    bmm_commitment: None,
                    events: vec![]
                }],
                [1; 32],
                [9; 32]
            ),
            Err(AdapterError::DiscontinuousRange)
        );
    }

    #[test]
    fn contiguous_authenticated_range_passes() {
        let first = ParentAnchor {
            hash: [2; 32],
            previous_hash: [1; 32],
            height: 2,
            timestamp: 2,
            cumulative_work: [3; 32],
        };
        let second = ParentAnchor {
            hash: [4; 32],
            previous_hash: [2; 32],
            height: 3,
            timestamp: 3,
            cumulative_work: [5; 32],
        };
        let blocks = [
            EventBlock {
                anchor: first,
                bmm_commitment: None,
                events: vec![],
            },
            EventBlock {
                anchor: second,
                bmm_commitment: Some([9; 32]),
                events: vec![],
            },
        ];
        assert_eq!(validate_range(&blocks, [1; 32], [4; 32]), Ok(()));
    }

    struct ParentView(ParentAnchor);
    impl ParentChainView for ParentView {
        fn genesis_hash(&self) -> Result<Hash32, AdapterError> {
            Ok([7; 32])
        }
        fn canonical_anchor(&self, _: u32) -> Result<ParentAnchor, AdapterError> {
            Ok(self.0)
        }
    }
    #[test]
    fn parent_disagreement_fails_closed() {
        let anchor = ParentAnchor {
            hash: [1; 32],
            previous_hash: [2; 32],
            height: 3,
            timestamp: 3,
            cumulative_work: [4; 32],
        };
        assert_eq!(
            cross_check_parent(&ParentView(anchor), [7; 32], anchor),
            Ok(())
        );
        let reported_block_work = ParentAnchor {
            cumulative_work: [8; 32],
            ..anchor
        };
        assert_eq!(
            verified_parent_anchor(&ParentView(anchor), [7; 32], reported_block_work),
            Ok(anchor)
        );
        let wrong_timestamp = ParentAnchor {
            timestamp: anchor.timestamp + 1,
            ..anchor
        };
        assert_eq!(
            verified_parent_anchor(&ParentView(anchor), [7; 32], wrong_timestamp),
            Err(AdapterError::TipDisagreement)
        );
        let wrong = ParentAnchor {
            hash: [9; 32],
            ..anchor
        };
        assert_eq!(
            cross_check_parent(&ParentView(anchor), [7; 32], wrong),
            Err(AdapterError::TipDisagreement)
        );
    }

    #[test]
    fn parent_anchor_timestamp_json_round_trip_is_exact() {
        let anchor = ParentAnchor {
            hash: [1; 32],
            previous_hash: [2; 32],
            height: 3,
            timestamp: 1_750_000_000,
            cumulative_work: [4; 32],
        };
        let encoded = serde_json::to_vec(&anchor).unwrap();
        assert_eq!(
            serde_json::from_slice::<ParentAnchor>(&encoded).unwrap(),
            anchor
        );
    }
}
