//! Startup and reconnect reconciliation from authenticated stock-enforcer data.

use drivechain_adapter::{
    AdapterError, AuthenticatedRange, Ctip, ExpectedIdentity, Identity, ParentAnchor,
    ParentChainView, ParentStreamEvent, cross_check_parent, grpc::GrpcEnforcerAdapter,
    validate_identity, verified_parent_anchor,
};
use drivechain_types::Hash32;
use thiserror::Error;

use crate::journal::{
    CtipRecord, HaltReason, JournalError, JournalStore, JournalStoreError, ParentRecord, Transition,
};

#[allow(async_fn_in_trait)]
pub trait ReconciliationAdapter {
    async fn identity(&mut self) -> Result<Identity, AdapterError>;
    async fn canonical_tip(&mut self) -> Result<ParentAnchor, AdapterError>;
    async fn authenticated_events_range(
        &mut self,
        start_exclusive: Hash32,
        end_inclusive: Hash32,
        limit: u32,
    ) -> Result<AuthenticatedRange, AdapterError>;
    async fn ctip(&mut self) -> Result<Option<Ctip>, AdapterError>;
}

impl ReconciliationAdapter for GrpcEnforcerAdapter {
    async fn identity(&mut self) -> Result<Identity, AdapterError> {
        GrpcEnforcerAdapter::identity(self).await
    }

    async fn canonical_tip(&mut self) -> Result<ParentAnchor, AdapterError> {
        GrpcEnforcerAdapter::canonical_tip(self).await
    }

    async fn authenticated_events_range(
        &mut self,
        start_exclusive: Hash32,
        end_inclusive: Hash32,
        limit: u32,
    ) -> Result<AuthenticatedRange, AdapterError> {
        GrpcEnforcerAdapter::authenticated_events_range(self, start_exclusive, end_inclusive, limit)
            .await
    }

    async fn ctip(&mut self) -> Result<Option<Ctip>, AdapterError> {
        GrpcEnforcerAdapter::ctip(self).await
    }
}

#[derive(Debug, Error)]
pub enum ReconcileError {
    #[error("adapter rejected reconciliation: {0}")]
    Adapter(#[from] AdapterError),
    #[error("controller journal rejected reconciliation: {0}")]
    Store(#[from] JournalStoreError),
}

#[derive(Clone, Copy, Debug)]
pub struct ReconcileTarget {
    pub expected: ExpectedIdentity,
    pub start_exclusive: Hash32,
    pub end_inclusive: Hash32,
    pub max_blocks: u32,
    pub require_submissions: bool,
}

pub async fn reconcile_to_tip<A: ReconciliationAdapter, P: ParentChainView>(
    store: &mut JournalStore,
    adapter: &mut A,
    parent: &P,
    target: ReconcileTarget,
) -> Result<(), ReconcileError> {
    let identity = adapter.identity().await?;
    validate_identity(&identity, target.expected, target.require_submissions)?;
    let tip = adapter.canonical_tip().await?;
    if tip.hash != target.end_inclusive {
        halt(store, HaltReason::ParentDisagreement)?;
        return Err(AdapterError::TipDisagreement.into());
    }
    if let Err(error) = cross_check_parent(parent, target.expected.parent_genesis, tip) {
        halt(store, HaltReason::ParentDisagreement)?;
        return Err(error.into());
    }
    let mut range = match adapter
        .authenticated_events_range(
            target.start_exclusive,
            target.end_inclusive,
            target.max_blocks,
        )
        .await
    {
        Ok(range) => range,
        Err(error) => {
            halt(store, HaltReason::MissingHistory)?;
            return Err(error.into());
        }
    };
    // Verify the complete parent ancestry before persisting the first block so
    // a disagreement cannot leave a partially advanced durable range.
    for block in &mut range.blocks {
        match verified_parent_anchor(parent, target.expected.parent_genesis, block.anchor) {
            Ok(parent_anchor) => {
                block.anchor = parent_anchor;
            }
            Err(error) => {
                halt(store, HaltReason::ParentDisagreement)?;
                return Err(error.into());
            }
        };
    }
    let current_ctip = adapter.ctip().await?;
    let final_index = range.blocks.len().checked_sub(1);
    for (index, block) in range.blocks.into_iter().enumerate() {
        let ctip_after = (Some(index) == final_index)
            .then_some(current_ctip)
            .flatten()
            .map(ctip_record);
        let transition = Transition::ConnectParent {
            record: ParentRecord {
                hash: block.anchor.hash,
                previous_hash: block.anchor.previous_hash,
                height: block.anchor.height,
                timestamp: block.anchor.timestamp,
                cumulative_work: block.anchor.cumulative_work,
                bmm_commitment: block.bmm_commitment,
                events: block.events,
                ctip_after,
                raw_enforcer_response: range.raw_response.clone(),
            },
        };
        if let Err(error) = store.apply(transition) {
            let reason = match &error {
                JournalStoreError::Transition(JournalError::CtipMismatch) => {
                    HaltReason::CtipMismatch
                }
                _ => HaltReason::CorruptState,
            };
            halt(store, reason)?;
            return Err(error.into());
        }
    }
    if let Err(error) = store.journal().verify_ctip() {
        halt(store, HaltReason::CtipMismatch)?;
        return Err(JournalStoreError::Transition(error).into());
    }
    if let Some(cleared) = store.journal().core().halted.clone()
        && !matches!(
            cleared,
            HaltReason::MissingCandidateData { .. } | HaltReason::CorruptState
        )
    {
        store.apply(Transition::Resume { cleared })?;
    }
    Ok(())
}

pub fn apply_stream_event<P: ParentChainView>(
    store: &mut JournalStore,
    parent: &P,
    expected_genesis: Hash32,
    event: ParentStreamEvent,
) -> Result<(), ReconcileError> {
    match event {
        ParentStreamEvent::Connect {
            mut block,
            raw_response,
        } => {
            match verified_parent_anchor(parent, expected_genesis, block.anchor) {
                Ok(parent_anchor) => {
                    block.anchor = parent_anchor;
                }
                Err(error) => {
                    halt(store, HaltReason::ParentDisagreement)?;
                    return Err(error.into());
                }
            };
            store.apply(Transition::ConnectParent {
                record: ParentRecord {
                    hash: block.anchor.hash,
                    previous_hash: block.anchor.previous_hash,
                    height: block.anchor.height,
                    timestamp: block.anchor.timestamp,
                    cumulative_work: block.anchor.cumulative_work,
                    bmm_commitment: block.bmm_commitment,
                    events: block.events,
                    ctip_after: None,
                    raw_enforcer_response: raw_response,
                },
            })?;
        }
        ParentStreamEvent::Disconnect { hash, raw_response } => {
            store.apply(Transition::DisconnectParent {
                hash,
                raw_enforcer_response: raw_response,
            })?;
        }
    }
    Ok(())
}

fn halt(store: &mut JournalStore, reason: HaltReason) -> Result<(), JournalStoreError> {
    store.apply(Transition::Halt { reason })
}

fn ctip_record(value: Ctip) -> CtipRecord {
    CtipRecord {
        txid: value.outpoint.txid,
        vout: value.outpoint.vout,
        value_parent_atomic: value.value_sats,
        sequence: value.sequence,
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, fs};

    use drivechain_adapter::{Capabilities, EventBlock};
    use drivechain_types::{Cursor, Deposit, OutPoint, ParentEvent, ParentEventTag};

    use super::*;

    struct MockAdapter {
        identity: Identity,
        tip: ParentAnchor,
        range: Option<AuthenticatedRange>,
        ctip: Option<Ctip>,
    }

    impl ReconciliationAdapter for MockAdapter {
        async fn identity(&mut self) -> Result<Identity, AdapterError> {
            Ok(self.identity.clone())
        }
        async fn canonical_tip(&mut self) -> Result<ParentAnchor, AdapterError> {
            Ok(self.tip)
        }
        async fn authenticated_events_range(
            &mut self,
            _: Hash32,
            _: Hash32,
            _: u32,
        ) -> Result<AuthenticatedRange, AdapterError> {
            self.range.take().ok_or(AdapterError::Unavailable)
        }
        async fn ctip(&mut self) -> Result<Option<Ctip>, AdapterError> {
            Ok(self.ctip)
        }
    }

    struct ParentView {
        genesis: Hash32,
        anchors: BTreeMap<u32, ParentAnchor>,
    }

    impl ParentChainView for ParentView {
        fn genesis_hash(&self) -> Result<Hash32, AdapterError> {
            Ok(self.genesis)
        }
        fn canonical_anchor(&self, height: u32) -> Result<ParentAnchor, AdapterError> {
            self.anchors
                .get(&height)
                .copied()
                .ok_or(AdapterError::Unavailable)
        }
    }

    fn temporary_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "evmdc-reconcile-{name}-{}-{}.json",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ))
    }

    fn fixtures() -> (ExpectedIdentity, MockAdapter, ParentView, Hash32, Hash32) {
        let genesis = [9; 32];
        let start = [1; 32];
        let end = [2; 32];
        let anchor = ParentAnchor {
            hash: end,
            previous_hash: start,
            height: 2,
            timestamp: 1_750_000_002,
            cumulative_work: [3; 32],
        };
        let deposit = Deposit {
            slot: 6,
            sequence: 0,
            outpoint: OutPoint {
                txid: [4; 32],
                vout: 1,
            },
            recipient: [5; 20],
            parent_atomic_amount: 100,
        };
        let expected = ExpectedIdentity {
            parent_genesis: genesis,
            slot: 6,
            proposal_hash: [8; 32],
        };
        let adapter = MockAdapter {
            identity: Identity {
                protocol_version: 1,
                network: "NETWORK_SIGNET".into(),
                parent_genesis: genesis,
                slot: 6,
                proposal_hash: [8; 32],
                activation_height: 1,
                capabilities: Capabilities {
                    historical_ranges: true,
                    connect_disconnect_stream: true,
                    bmm_lookup: true,
                    ctip_lookup: true,
                    bundle_details: false,
                    bmm_submission: true,
                    bundle_broadcast: true,
                },
            },
            tip: anchor,
            range: Some(AuthenticatedRange {
                blocks: vec![EventBlock {
                    anchor,
                    bmm_commitment: None,
                    events: vec![ParentEvent {
                        cursor: Cursor {
                            parent_height: 2,
                            parent_hash: end,
                            event_index: 0,
                        },
                        tag: ParentEventTag::Deposit,
                        payload: deposit.encode(),
                    }],
                }],
                raw_response: vec![0xaa],
            }),
            ctip: Some(Ctip {
                outpoint: OutPoint {
                    txid: [6; 32],
                    vout: 0,
                },
                value_sats: 100,
                sequence: 0,
            }),
        };
        let parent_anchor = ParentAnchor {
            cumulative_work: [7; 32],
            ..anchor
        };
        let parent = ParentView {
            genesis,
            anchors: BTreeMap::from([(2, parent_anchor)]),
        };
        (expected, adapter, parent, start, end)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reconciles_authenticated_range_and_persists_raw_evidence() {
        let path = temporary_path("success");
        let _ = fs::remove_file(&path);
        let mut store = JournalStore::open(&path, "manifest", 6).unwrap();
        let (expected, mut adapter, parent, start, end) = fixtures();
        reconcile_to_tip(
            &mut store,
            &mut adapter,
            &parent,
            ReconcileTarget {
                expected,
                start_exclusive: start,
                end_inclusive: end,
                max_blocks: 10,
                require_submissions: true,
            },
        )
        .await
        .unwrap();
        assert_eq!(store.journal().supply().deposits, 100);
        assert_eq!(
            store.journal().core().parents[0].raw_enforcer_response,
            [0xaa]
        );
        assert_eq!(store.journal().core().parents[0].cumulative_work, [7; 32]);
        assert_eq!(store.journal().core().parents[0].timestamp, 1_750_000_002);
        store.verify_rebuild().unwrap();
        fs::remove_file(path).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn parent_disagreement_persists_safe_halt_before_range_application() {
        let path = temporary_path("halt");
        let _ = fs::remove_file(&path);
        let mut store = JournalStore::open(&path, "manifest", 6).unwrap();
        let (expected, mut adapter, mut parent, start, end) = fixtures();
        parent.anchors.insert(
            2,
            ParentAnchor {
                hash: [7; 32],
                ..adapter.tip
            },
        );
        assert!(matches!(
            reconcile_to_tip(
                &mut store,
                &mut adapter,
                &parent,
                ReconcileTarget {
                    expected,
                    start_exclusive: start,
                    end_inclusive: end,
                    max_blocks: 10,
                    require_submissions: true,
                },
            )
            .await,
            Err(ReconcileError::Adapter(AdapterError::TipDisagreement))
        ));
        assert_eq!(
            store.journal().core().halted,
            Some(HaltReason::ParentDisagreement)
        );
        assert!(store.journal().core().parents.is_empty());
        fs::remove_file(path).unwrap();
    }
}
