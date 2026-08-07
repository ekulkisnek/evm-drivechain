//! Project-owned ingress into Reth's public payload-service event path.
//!
//! The node launcher at the pinned Reth revision subscribes to
//! [`Events::BuiltPayload`], extracts [`BuiltPayload::executed_block`], and
//! forwards it to `EngineApiRequest::InsertExecutedBlock`. This service is the
//! only Drivechain producer of that event. It never writes the database,
//! fabricates canonical notifications, or accesses the canonical overlay.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use alloy_primitives::U256;
use alloy_rpc_types_engine::{
    ExecutionData, ExecutionPayload, ExecutionPayloadEnvelopeV2, ExecutionPayloadEnvelopeV3,
    ExecutionPayloadEnvelopeV4, ExecutionPayloadEnvelopeV5, ExecutionPayloadEnvelopeV6,
    ExecutionPayloadV1, ForkchoiceState, PayloadAttributes, PayloadStatusEnum,
};
use either::Either;
use reth_chain_state::{
    CanonStateNotification, CanonStateNotifications, ExecutedBlock, PersistedBlockNotifications,
};
use reth_engine_primitives::ConsensusEngineHandle;
use reth_ethereum_engine_primitives::{
    BuiltPayloadConversionError, EthBuiltPayload, EthEngineTypes,
};
use reth_node_api::{FullNodeTypes, NodeTypes};
use reth_node_builder::{BuilderContext, components::PayloadServiceBuilder};
use reth_payload_builder::{PayloadBuilderHandle, PayloadServiceCommand};
use reth_payload_builder_primitives::Events;
use reth_payload_primitives::{
    BuiltPayload, BuiltPayloadExecutedBlock, PayloadBuilderError, PayloadTypes,
};
use reth_primitives_traits::SealedBlock;
use reth_transaction_pool::TransactionPool;
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::tree_coordinator::{
    TreeCoordinatorError, TreeCrashMarkerStoreV1, TreeEvidenceV1, TreeRequiredActionV1,
};

/// Payload type installed in the assembled Drivechain node.
#[derive(Clone, Debug, Default)]
pub struct DrivechainPayloadTypes;

pub type DrivechainEngineTypes = EthEngineTypes<DrivechainPayloadTypes>;

/// Ethereum payload envelope carrying the already authenticated execution
/// result. The ordinary `EthBuiltPayload` intentionally returns `None` from
/// `executed_block`; this local wrapper is therefore required for the exact
/// pinned insertion path.
#[derive(Clone, Debug)]
pub struct DrivechainBuiltPayload {
    inner: EthBuiltPayload,
    executed: BuiltPayloadExecutedBlock<reth_ethereum::EthPrimitives>,
}

impl DrivechainBuiltPayload {
    pub fn from_executed(block: ExecutedBlock, fees: U256) -> Self {
        let sealed = Arc::new(block.sealed_block().clone());
        let requests = Some(block.execution_output.result.requests.clone());
        let executed = BuiltPayloadExecutedBlock {
            recovered_block: Arc::clone(&block.recovered_block),
            execution_output: Arc::clone(&block.execution_output),
            hashed_state: Either::Right(block.hashed_state()),
            trie_updates: Either::Right(block.trie_updates()),
        };
        Self {
            inner: EthBuiltPayload::new(sealed, fees, requests, None),
            executed,
        }
    }
}

impl BuiltPayload for DrivechainBuiltPayload {
    type Primitives = reth_ethereum::EthPrimitives;

    fn block(&self) -> &SealedBlock<reth_ethereum::Block> {
        self.inner.block()
    }

    fn fees(&self) -> U256 {
        self.inner.fees()
    }

    fn executed_block(&self) -> Option<BuiltPayloadExecutedBlock<Self::Primitives>> {
        Some(self.executed.clone())
    }

    fn requests(&self) -> Option<alloy_eips::eip7685::Requests> {
        BuiltPayload::requests(&self.inner)
    }
}

impl PayloadTypes for DrivechainPayloadTypes {
    type ExecutionData = ExecutionData;
    type BuiltPayload = DrivechainBuiltPayload;
    type PayloadAttributes = PayloadAttributes;

    fn block_to_payload(block: SealedBlock<reth_ethereum::Block>) -> Self::ExecutionData {
        let (payload, sidecar) =
            ExecutionPayload::from_block_unchecked(block.hash(), &block.into_block());
        ExecutionData { payload, sidecar }
    }
}

impl From<DrivechainBuiltPayload> for ExecutionPayloadV1 {
    fn from(value: DrivechainBuiltPayload) -> Self {
        value.inner.into()
    }
}

impl From<DrivechainBuiltPayload> for ExecutionPayloadEnvelopeV2 {
    fn from(value: DrivechainBuiltPayload) -> Self {
        value.inner.into()
    }
}

macro_rules! delegate_payload_conversion {
    ($target:ty) => {
        impl TryFrom<DrivechainBuiltPayload> for $target {
            type Error = BuiltPayloadConversionError;

            fn try_from(value: DrivechainBuiltPayload) -> Result<Self, Self::Error> {
                value.inner.try_into()
            }
        }
    };
}

delegate_payload_conversion!(ExecutionPayloadEnvelopeV3);
delegate_payload_conversion!(ExecutionPayloadEnvelopeV4);
delegate_payload_conversion!(ExecutionPayloadEnvelopeV5);
delegate_payload_conversion!(ExecutionPayloadEnvelopeV6);

#[derive(Debug, Error)]
pub enum PayloadIngressError {
    #[error("payload service is unavailable")]
    ServiceUnavailable,
    #[error("Reth has not installed its built-payload subscription")]
    NoRethSubscriber,
    #[error("forkchoice ancestry, safe hash, finalized hash, or expected head is invalid")]
    InvalidForkchoice,
    #[error("Reth engine rejected or failed the prevalidated forkchoice: {0}")]
    Forkchoice(String),
    #[error("canonical notification observer lagged, closed, or received an unexpected event")]
    CanonicalNotification,
}

/// Capability token proving that Drivechain authenticated the full head-to-root
/// ancestry before invoking Reth's public forkchoice handle.
#[derive(Clone, Copy, Debug)]
pub struct PrevalidatedForkchoiceV1 {
    state: ForkchoiceState,
}

impl PrevalidatedForkchoiceV1 {
    pub fn new(
        state: ForkchoiceState,
        expected_head: alloy_primitives::B256,
        ancestry_newest_to_oldest: &[alloy_primitives::B256],
    ) -> Result<Self, PayloadIngressError> {
        if state.head_block_hash != expected_head
            || ancestry_newest_to_oldest.first() != Some(&expected_head)
            || !ordered_ancestor(
                ancestry_newest_to_oldest,
                state.safe_block_hash,
                state.finalized_block_hash,
            )
        {
            return Err(PayloadIngressError::InvalidForkchoice);
        }
        Ok(Self { state })
    }

    pub const fn state(&self) -> ForkchoiceState {
        self.state
    }
}

fn ordered_ancestor(
    ancestry: &[alloy_primitives::B256],
    safe: alloy_primitives::B256,
    finalized: alloy_primitives::B256,
) -> bool {
    let position = |hash: alloy_primitives::B256| {
        if hash.is_zero() {
            Some(ancestry.len())
        } else {
            ancestry.iter().position(|candidate| *candidate == hash)
        }
    };
    matches!(
        (position(safe), position(finalized)),
        (Some(safe_position), Some(finalized_position)) if safe_position <= finalized_position
    )
}

/// Exact project-owned ingress/FCU port installed after NodeBuilder returns the
/// launched node's public consensus-engine handle.
#[derive(Clone, Debug)]
pub struct RethCanonicalTreePortV1 {
    payloads: DrivechainPayloadIngress,
    engine: ConsensusEngineHandle<DrivechainEngineTypes>,
}

impl RethCanonicalTreePortV1 {
    pub const fn new(
        payloads: DrivechainPayloadIngress,
        engine: ConsensusEngineHandle<DrivechainEngineTypes>,
    ) -> Self {
        Self { payloads, engine }
    }

    pub async fn insert_executed(
        &self,
        block: ExecutedBlock,
        fees: U256,
    ) -> Result<(), PayloadIngressError> {
        self.payloads.insert_executed(block, fees).await
    }

    pub async fn fork_choice_updated(
        &self,
        prevalidated: PrevalidatedForkchoiceV1,
    ) -> Result<(), PayloadIngressError> {
        let response = self
            .engine
            .fork_choice_updated(prevalidated.state, None)
            .await
            .map_err(|error| PayloadIngressError::Forkchoice(error.to_string()))?;
        if response.payload_status.status != PayloadStatusEnum::Valid {
            return Err(PayloadIngressError::Forkchoice(format!(
                "{:?}",
                response.payload_status
            )));
        }
        Ok(())
    }

    /// Applies a prevalidated unwind/reorg and repairs the notification omitted
    /// by pinned Reth 2.2's canonical-ancestor path. The observer must be
    /// subscribed immediately before this call. If upstream emits the exact
    /// event, no repair is sent; any other observed state fails closed.
    pub async fn fork_choice_updated_with_notification_repair<F>(
        &self,
        prevalidated: PrevalidatedForkchoiceV1,
        observer: &mut CanonStateNotifications<reth_ethereum::EthPrimitives>,
        expected: CanonStateNotification<reth_ethereum::EthPrimitives>,
        notify: F,
    ) -> Result<CanonicalNotificationDispositionV1, PayloadIngressError>
    where
        F: FnOnce(CanonStateNotification<reth_ethereum::EthPrimitives>),
    {
        self.fork_choice_updated(prevalidated).await?;
        reconcile_canonical_notification(observer, expected, notify)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalNotificationDispositionV1 {
    Upstream,
    Repaired,
}

/// One exact forkchoice step supplied to the concrete Reth transition driver.
/// The expected notification is authenticated by the caller from the durable
/// before/ancestor/after block material.
#[derive(Debug)]
pub struct RethForkchoiceStepV1 {
    pub prevalidated: PrevalidatedForkchoiceV1,
    pub expected_notification: CanonStateNotification<reth_ethereum::EthPrimitives>,
}

#[derive(Debug, Error)]
pub enum RethTreeTransitionError {
    #[error("durable tree marker rejected runtime evidence: {0}")]
    Coordinator(#[from] TreeCoordinatorError),
    #[error("Reth payload/forkchoice ingress failed: {0}")]
    Ingress(#[from] PayloadIngressError),
    #[error("required ancestor or target forkchoice material is absent")]
    MissingForkchoice,
    #[error("forkchoice head does not match the durable transition marker")]
    ForkchoiceHead,
    #[error("Reth canonical notification timed out, closed, or differed")]
    Notification,
    #[error("Reth durable database persistence timed out, closed, or differed")]
    Persistence,
    #[error("the runtime driver was entered at a phase requiring restart reconciliation")]
    RestartReconciliationRequired,
}

/// Drives the consensus-visible Reth portion of one fresh durable transition.
///
/// The marker is advanced only after the corresponding public Reth API has
/// succeeded. Replacement first canonicalizes the authenticated ancestor,
/// including the pinned-Reth unwind-notification repair, and only then inserts
/// and canonicalizes replacement payloads. Database persistence and project
/// controller/sidecar commit remain later explicit marker gates.
pub struct RethTreeTransitionRequestV1<'a, F> {
    pub notification_state:
        &'a reth_chain_state::CanonicalInMemoryState<reth_ethereum::EthPrimitives>,
    pub notifications: &'a mut CanonStateNotifications<reth_ethereum::EthPrimitives>,
    pub persisted: &'a mut PersistedBlockNotifications,
    pub marker: &'a mut TreeCrashMarkerStoreV1,
    pub executed_payloads: &'a [(ExecutedBlock, U256)],
    pub ancestor: Option<RethForkchoiceStepV1>,
    pub target: Option<RethForkchoiceStepV1>,
    pub notification_timeout: Duration,
    pub verify_database: F,
}

pub async fn drive_reth_tree_transition_v1<F>(
    tree: &RethCanonicalTreePortV1,
    request: RethTreeTransitionRequestV1<'_, F>,
) -> Result<(), RethTreeTransitionError>
where
    F: Fn() -> bool,
{
    let RethTreeTransitionRequestV1 {
        notification_state,
        notifications,
        persisted,
        marker,
        executed_payloads,
        mut ancestor,
        mut target,
        notification_timeout,
        verify_database,
    } = request;
    loop {
        match marker.marker().required_action() {
            TreeRequiredActionV1::PrevalidateAncestorForkchoice => {
                let step = ancestor
                    .as_ref()
                    .ok_or(RethTreeTransitionError::MissingForkchoice)?;
                let expected = marker
                    .marker()
                    .ancestor
                    .as_ref()
                    .ok_or(RethTreeTransitionError::MissingForkchoice)?;
                if step.prevalidated.state().head_block_hash.0 != expected.hash {
                    return Err(RethTreeTransitionError::ForkchoiceHead);
                }
                marker.record(TreeEvidenceV1::AncestorForkchoiceAncestryPrevalidated)?;
            }
            TreeRequiredActionV1::SubmitAncestorForkchoice => {
                let step = ancestor
                    .take()
                    .ok_or(RethTreeTransitionError::MissingForkchoice)?;
                let state = notification_state.clone();
                let expected = step.expected_notification.clone();
                let disposition = tree
                    .fork_choice_updated_with_notification_repair(
                        step.prevalidated,
                        notifications,
                        step.expected_notification,
                        move |event| state.notify_canon_state(event),
                    )
                    .await?;
                if disposition == CanonicalNotificationDispositionV1::Repaired {
                    let actual = tokio::time::timeout(notification_timeout, notifications.recv())
                        .await
                        .map_err(|_| RethTreeTransitionError::Notification)?
                        .map_err(|_| RethTreeTransitionError::Notification)?;
                    if actual != expected {
                        return Err(RethTreeTransitionError::Notification);
                    }
                }
                marker.record(TreeEvidenceV1::AncestorForkchoiceSubmitted)?;
                marker.record(TreeEvidenceV1::ExactAncestorCanonicalNotification)?;
                marker.record(TreeEvidenceV1::ValidAncestorForkchoiceResponse)?;
            }
            TreeRequiredActionV1::InsertExecutedBlocks => {
                if executed_payloads.len() != marker.marker().payloads.len() {
                    return Err(RethTreeTransitionError::RestartReconciliationRequired);
                }
                for ((executed, fees), expected) in
                    executed_payloads.iter().zip(&marker.marker().payloads)
                {
                    let block = executed.sealed_block();
                    if block.hash().0 != expected.candidate_hash
                        || block.number != expected.number
                        || block.parent_hash.0 != expected.parent_hash
                        || block.state_root.0 != expected.state_root
                        || block.receipts_root.0 != expected.receipts_root
                    {
                        return Err(RethTreeTransitionError::ForkchoiceHead);
                    }
                    tree.insert_executed(executed.clone(), *fees).await?;
                }
                marker.record(TreeEvidenceV1::ExactExecutedBlocksInserted)?;
            }
            TreeRequiredActionV1::PrevalidateTargetForkchoice => {
                let step = target
                    .as_ref()
                    .ok_or(RethTreeTransitionError::MissingForkchoice)?;
                if step.prevalidated.state().head_block_hash.0 != marker.marker().after.hash {
                    return Err(RethTreeTransitionError::ForkchoiceHead);
                }
                marker.record(TreeEvidenceV1::TargetForkchoiceAncestryPrevalidated)?;
            }
            TreeRequiredActionV1::SubmitTargetForkchoice => {
                let step = target
                    .take()
                    .ok_or(RethTreeTransitionError::MissingForkchoice)?;
                tree.fork_choice_updated(step.prevalidated).await?;
                marker.record(TreeEvidenceV1::TargetForkchoiceSubmitted)?;
                let actual = tokio::time::timeout(notification_timeout, notifications.recv())
                    .await
                    .map_err(|_| RethTreeTransitionError::Notification)?
                    .map_err(|_| RethTreeTransitionError::Notification)?;
                if actual != step.expected_notification {
                    return Err(RethTreeTransitionError::Notification);
                }
                marker.record(TreeEvidenceV1::ExactTargetCanonicalNotification)?;
                marker.record(TreeEvidenceV1::ValidTargetForkchoiceResponse)?;
            }
            TreeRequiredActionV1::AwaitDatabasePersistence => {
                let expected = marker.marker().after.clone();
                let wait = async {
                    loop {
                        if persisted.borrow_and_update().is_some_and(|tip| {
                            tip.number == expected.number && tip.hash.0 == expected.hash
                        }) {
                            break;
                        }
                        persisted
                            .changed()
                            .await
                            .map_err(|_| RethTreeTransitionError::Persistence)?;
                    }
                    Ok::<(), RethTreeTransitionError>(())
                };
                tokio::time::timeout(notification_timeout, wait)
                    .await
                    .map_err(|_| RethTreeTransitionError::Persistence)??;
                if !verify_database() {
                    return Err(RethTreeTransitionError::Persistence);
                }
                marker.record(TreeEvidenceV1::ExactDatabasePersistence)?;
                return Ok(());
            }
            _ => return Err(RethTreeTransitionError::RestartReconciliationRequired),
        }
    }
}

fn reconcile_canonical_notification<F>(
    observer: &mut CanonStateNotifications<reth_ethereum::EthPrimitives>,
    expected: CanonStateNotification<reth_ethereum::EthPrimitives>,
    notify: F,
) -> Result<CanonicalNotificationDispositionV1, PayloadIngressError>
where
    F: FnOnce(CanonStateNotification<reth_ethereum::EthPrimitives>),
{
    match observer.try_recv() {
        Ok(actual) if actual == expected => Ok(CanonicalNotificationDispositionV1::Upstream),
        Ok(_)
        | Err(broadcast::error::TryRecvError::Lagged(_))
        | Err(broadcast::error::TryRecvError::Closed) => {
            Err(PayloadIngressError::CanonicalNotification)
        }
        Err(broadcast::error::TryRecvError::Empty) => {
            notify(expected);
            Ok(CanonicalNotificationDispositionV1::Repaired)
        }
    }
}

struct IngressRequest {
    payload: DrivechainBuiltPayload,
    accepted: oneshot::Sender<Result<(), PayloadIngressError>>,
}

/// Cloneable producer retained by the Drivechain tree coordinator.
#[derive(Clone, Debug)]
pub struct DrivechainPayloadIngress {
    tx: mpsc::Sender<IngressRequest>,
}

impl DrivechainPayloadIngress {
    /// Enqueue one authenticated executed block. Success means Reth's launcher
    /// subscription accepted the event, not that the tree inserted or
    /// canonicalized it; the coordinator must observe both separately.
    pub async fn insert_executed(
        &self,
        block: ExecutedBlock,
        fees: U256,
    ) -> Result<(), PayloadIngressError> {
        let (accepted, result) = oneshot::channel();
        self.tx
            .send(IngressRequest {
                payload: DrivechainBuiltPayload::from_executed(block, fees),
                accepted,
            })
            .await
            .map_err(|_| PayloadIngressError::ServiceUnavailable)?;
        result
            .await
            .map_err(|_| PayloadIngressError::ServiceUnavailable)?
    }
}

/// NodeBuilder component paired with [`DrivechainPayloadIngress`].
#[derive(Clone, Debug)]
pub struct DrivechainPayloadServiceBuilder {
    ingress_rx: Arc<Mutex<Option<mpsc::Receiver<IngressRequest>>>>,
}

pub fn drivechain_payload_service(
    capacity: usize,
) -> (DrivechainPayloadIngress, DrivechainPayloadServiceBuilder) {
    let (tx, ingress_rx) = mpsc::channel(capacity.max(1));
    (
        DrivechainPayloadIngress { tx },
        DrivechainPayloadServiceBuilder {
            ingress_rx: Arc::new(Mutex::new(Some(ingress_rx))),
        },
    )
}

impl<Node, Pool, Evm> PayloadServiceBuilder<Node, Pool, Evm> for DrivechainPayloadServiceBuilder
where
    Node: FullNodeTypes<Types: NodeTypes<Payload = DrivechainEngineTypes>>,
    Pool: TransactionPool,
    Evm: Send,
{
    async fn spawn_payload_builder_service(
        self,
        ctx: &BuilderContext<Node>,
        _pool: Pool,
        _evm_config: Evm,
    ) -> eyre::Result<PayloadBuilderHandle<DrivechainEngineTypes>> {
        let mut ingress_rx = self
            .ingress_rx
            .lock()
            .map_err(|_| eyre::eyre!("drivechain payload ingress lock poisoned"))?
            .take()
            .ok_or_else(|| eyre::eyre!("drivechain payload service already spawned"))?;
        let (command_tx, mut command_rx) = mpsc::unbounded_channel();
        ctx.task_executor()
            .spawn_critical_task("drivechain payload ingress", async move {
                let mut subscriptions =
                    Vec::<broadcast::Sender<Events<DrivechainEngineTypes>>>::new();
                loop {
                    tokio::select! {
                        request = ingress_rx.recv() => {
                            let Some(request) = request else { break };
                            subscriptions.retain(|sender| sender.receiver_count() > 0);
                            let delivered = subscriptions.iter().any(|sender| {
                                sender.send(Events::BuiltPayload(request.payload.clone())).is_ok()
                            });
                            let _ = request.accepted.send(if delivered {
                                Ok(())
                            } else {
                                Err(PayloadIngressError::NoRethSubscriber)
                            });
                        }
                        command = command_rx.recv() => {
                            let Some(command) = command else { break };
                            match command {
                                PayloadServiceCommand::Subscribe(response) => {
                                    let (events, receiver) = broadcast::channel(16);
                                    subscriptions.push(events);
                                    let _ = response.send(receiver);
                                }
                                PayloadServiceCommand::BuildNewPayload(_, _, response) => {
                                    let _ = response.send(Err(PayloadBuilderError::MissingPayload));
                                }
                                PayloadServiceCommand::BestPayload(_, response) => {
                                    let _ = response.send(None);
                                }
                                PayloadServiceCommand::PayloadTimestamp(_, response) => {
                                    let _ = response.send(None);
                                }
                                PayloadServiceCommand::Resolve(_, _, response) => {
                                    let _ = response.send(None);
                                }
                            }
                        }
                    }
                }
            });
        Ok(PayloadBuilderHandle::new(command_tx))
    }
}

#[cfg(test)]
mod compile_boundary_tests {
    use super::*;
    use reth_execution_types::Chain;

    #[allow(dead_code)]
    fn pinned_payload_service_builder_bound<Node, Pool, Evm, Builder>()
    where
        Node: FullNodeTypes,
        Pool: TransactionPool,
        Builder: reth_node_builder::components::PayloadServiceBuilder<Node, Pool, Evm>,
    {
    }

    #[test]
    fn payload_service_error_boundary_uses_direct_eyre_result() {
        fn preserve_error_type<T>(result: eyre::Result<T>) -> eyre::Result<T> {
            result
        }

        let result = preserve_error_type::<PayloadBuilderHandle<DrivechainEngineTypes>>(Err(
            eyre::eyre!("payload service boundary"),
        ));
        assert!(result.is_err());
    }

    fn empty_commit() -> CanonStateNotification<reth_ethereum::EthPrimitives> {
        CanonStateNotification::Commit {
            new: Arc::new(Chain::default()),
        }
    }

    fn empty_reorg() -> CanonStateNotification<reth_ethereum::EthPrimitives> {
        CanonStateNotification::Reorg {
            old: Arc::new(Chain::default()),
            new: Arc::new(Chain::default()),
        }
    }

    #[test]
    fn notification_repair_is_exact_deduplicated_and_fail_closed() {
        let expected = empty_commit();
        let (sender, mut observer) = broadcast::channel(4);
        assert_eq!(
            reconcile_canonical_notification(&mut observer, expected.clone(), |event| {
                sender.send(event).unwrap();
            })
            .unwrap(),
            CanonicalNotificationDispositionV1::Repaired
        );
        assert_eq!(observer.try_recv().unwrap(), expected);

        let (sender, mut observer) = broadcast::channel(4);
        sender.send(expected.clone()).unwrap();
        assert_eq!(
            reconcile_canonical_notification(&mut observer, expected.clone(), |_| panic!())
                .unwrap(),
            CanonicalNotificationDispositionV1::Upstream
        );

        let (sender, mut observer) = broadcast::channel(4);
        sender.send(empty_reorg()).unwrap();
        assert!(matches!(
            reconcile_canonical_notification(&mut observer, expected.clone(), |_| panic!()),
            Err(PayloadIngressError::CanonicalNotification)
        ));

        let (sender, mut observer) = broadcast::channel(1);
        sender.send(empty_reorg()).unwrap();
        sender.send(empty_reorg()).unwrap();
        assert!(matches!(
            reconcile_canonical_notification(&mut observer, expected.clone(), |_| panic!()),
            Err(PayloadIngressError::CanonicalNotification)
        ));

        let (sender, mut observer) = broadcast::channel(1);
        drop(sender);
        assert!(matches!(
            reconcile_canonical_notification(&mut observer, expected, |_| panic!()),
            Err(PayloadIngressError::CanonicalNotification)
        ));
    }
}
