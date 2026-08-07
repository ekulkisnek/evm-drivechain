//! Live-node orchestration boundary for persisted BMM candidates.
//!
//! This module deliberately owns no consensus rules of its own. It wires the
//! durable BMM store, the stock-enforcer bid transport, candidate-byte
//! rehydration, the Reth staging boundary, and the canonical write-ahead
//! coordinator in the only permitted order.

use std::{
    collections::BTreeSet,
    fmt::Display,
    future::Future,
    marker::PhantomData,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use alloy_consensus::BlockHeader;
use alloy_primitives::{B256, U256};
use alloy_rpc_types_engine::ForkchoiceState;
use drivechain_adapter::{AdapterError, grpc::GrpcEnforcerAdapter};
use drivechain_controller::journal::{JournalStore, JournalStoreError, ParentRecord, Transition};
use drivechain_engine::block_environment::BlockEnvironmentConfigV1;
use drivechain_rpc::{FinalityLabel, FinalityStatus};
use drivechain_types::{Hash32, WithdrawalRequest};
use reth_chain_state::{
    CanonStateNotifications, ComputedTrieData, ExecutedBlock, NewCanonicalChain,
    PersistedBlockNotifications,
};
use reth_ethereum::{Block, primitives::SealedBlock};
use reth_execution_types::BlockExecutionOutput;
use reth_provider::{
    BlockHashReader, BlockNumReader, BlockReader, HeaderProvider, providers::ProviderNodeTypes,
};
use reth_transaction_pool::TransactionPool;
use thiserror::Error;

use crate::{
    bmm::{
        BMM_FINALIZED_PARENT_DEPTH, BMM_SAFE_PARENT_DEPTH, BidIntentOutcome, BidRequest, BmmError,
        BmmStore, ParentAcceptance, ParentPreflight, ParentTreePlanV1, PersistedCandidate,
    },
    canonical_persistence::{
        CanonicalCoordinator, CanonicalDatabase, CanonicalHead, CanonicalMutation,
        CanonicalPersistenceError, CommitOutcome, ExternalCanonicalPreviewV1,
        LOCAL_METADATA_CAPABILITY, MetadataCompatibility, MetadataCompatibilityInput,
        metadata_compatibility,
    },
    canonical_tree::{CanonicalConvergenceV1, CanonicalTipV1},
    payload_service::{
        PayloadIngressError, PrevalidatedForkchoiceV1, RethCanonicalTreePortV1,
        RethForkchoiceStepV1, RethTreeTransitionError, RethTreeTransitionRequestV1,
        drive_reth_tree_transition_v1,
    },
    reth_canonical_database::{RethCanonicalDatabase, RethCanonicalDatabaseError},
    reth_rehydrator::EthereumExecutedBlockRehydrator,
    tree_coordinator::{
        PreparedTreeTransitionV1, TreeCoordinatorError, TreeCrashMarkerStoreV1, TreeCrashPhaseV1,
        TreeTransitionHeadsV1, TreeTransitionKindV1,
    },
};

pub type BidFuture<'a> = Pin<Box<dyn Future<Output = Result<Hash32, AdapterError>> + Send + 'a>>;

/// Exact async subset of the unmodified stock-enforcer wallet API used by a
/// producer. The durable `Submitting` intent is written before this method is
/// called.
pub trait StockEnforcerBmm {
    fn submit_bid<'a>(&'a mut self, request: &'a BidRequest) -> BidFuture<'a>;
}

impl StockEnforcerBmm for GrpcEnforcerAdapter {
    fn submit_bid<'a>(&'a mut self, request: &'a BidRequest) -> BidFuture<'a> {
        Box::pin(async move {
            let identity = self.identity().await?;
            if identity.protocol_version != crate::bmm::BMM_PROTOCOL_VERSION
                || identity.slot != crate::bmm::BMM_SIDECHAIN_SLOT
            {
                return Err(AdapterError::Identity);
            }
            if !identity.capabilities.bmm_submission {
                return Err(AdapterError::Capability);
            }
            self.submit_bmm_bid(
                request.candidate_hash,
                request.side_height,
                request.value_parent_atomic,
                request.previous_side_hash,
            )
            .await
        })
    }
}

/// Rehydrates the exact persisted candidate bytes and stages the resulting
/// executed block in the database that will be passed to the canonical
/// coordinator. Implementations must independently verify block hash, parent,
/// number, state root, receipts root, sidecar, and complete execution plan.
pub trait CandidateImportStager<D> {
    type Error: Display;

    fn rehydrate_and_stage(
        &mut self,
        database: &mut D,
        candidate: &PersistedCandidate,
    ) -> Result<StagedCandidateImport, Self::Error>;
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StagedCandidateImport {
    pub portal_requests: Vec<WithdrawalRequest>,
}

pub struct RehydratedCandidate<P: reth_primitives_traits::NodePrimitives> {
    pub executed: ExecutedBlock<P>,
    pub portal_requests: Vec<WithdrawalRequest>,
}

/// Pinned-Reth-specific decoder boundary. The implementation must decode the
/// full canonical block bytes, recover senders, replay the persisted
/// `ExecutionPlan` and ordinary transactions against the canonical parent,
/// calculate trie/receipt data, and return an `ExecutedBlock`.
pub trait RethExecutedBlockRehydrator<N: ProviderNodeTypes> {
    type Error: Display;

    fn rehydrate(
        &mut self,
        candidate: &PersistedCandidate,
    ) -> Result<RehydratedCandidate<N::Primitives>, Self::Error>;
}

/// Concrete bridge from an exact Reth decoder into the already-validated
/// `RethCanonicalDatabase::stage_import` boundary.
pub struct RethCandidateStager<N: ProviderNodeTypes, R> {
    rehydrator: R,
    node: PhantomData<fn() -> N>,
}

impl<N: ProviderNodeTypes, R> RethCandidateStager<N, R> {
    pub const fn new(rehydrator: R) -> Self {
        Self {
            rehydrator,
            node: PhantomData,
        }
    }

    pub fn into_inner(self) -> R {
        self.rehydrator
    }
}

impl<N, R> CandidateImportStager<RethCanonicalDatabase<'_, N>> for RethCandidateStager<N, R>
where
    N: ProviderNodeTypes,
    R: RethExecutedBlockRehydrator<N>,
{
    type Error = LiveRethStageError;

    fn rehydrate_and_stage(
        &mut self,
        database: &mut RethCanonicalDatabase<'_, N>,
        candidate: &PersistedCandidate,
    ) -> Result<StagedCandidateImport, Self::Error> {
        candidate
            .validate()
            .map_err(|error| LiveRethStageError::Rehydration(error.to_string()))?;
        let rehydrated = self
            .rehydrator
            .rehydrate(candidate)
            .map_err(|error| LiveRethStageError::Rehydration(error.to_string()))?;
        let executed = rehydrated.executed;
        candidate
            .validate_portal_requests(&rehydrated.portal_requests)
            .map_err(|error| LiveRethStageError::Rehydration(error.to_string()))?;
        let recovered = executed.recovered_block();
        if recovered.hash().0 != candidate.block.head.hash
            || recovered.number() != candidate.block.head.number
            || recovered.parent_hash().0 != candidate.block.parent_hash
            || recovered.state_root().0 != candidate.block.head.state_root
            || recovered.receipts_root().0 != candidate.block.head.receipts_root
        {
            return Err(LiveRethStageError::ExecutedBlockMismatch);
        }
        database
            .stage_import(executed)
            .map_err(LiveRethStageError::Database)?;
        Ok(StagedCandidateImport {
            portal_requests: rehydrated.portal_requests,
        })
    }
}

#[derive(Debug, Error)]
pub enum LiveRethStageError {
    #[error("candidate rehydration failed: {0}")]
    Rehydration(String),
    #[error("rehydrated block hash, ancestry or roots differ from the persisted candidate")]
    ExecutedBlockMismatch,
    #[error("Reth staging failed: {0}")]
    Database(#[from] RethCanonicalDatabaseError),
}

#[derive(Debug, Error)]
pub enum LiveNodeError {
    #[error("BMM coordinator rejected live-node operation: {0}")]
    Bmm(#[from] BmmError),
    #[error("stock-enforcer bid submission failed after intent persistence: {0}")]
    Adapter(#[from] AdapterError),
    #[error("persisted candidate cannot be rehydrated or staged; SAFE_HALT: {0}")]
    Rehydration(String),
    #[error("requested EVM block is not on the canonical BMM chain")]
    NonCanonicalBlock,
    #[error("canonical BMM block has no authenticated parent commitment")]
    MissingCanonicalAnchor,
    #[error("parent depth or frozen finality thresholds are invalid; SAFE_HALT")]
    InvalidFinality,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersistentNodeCapabilities {
    pub producer_metadata: Option<u16>,
    pub importer_metadata: Option<u16>,
}

impl Default for PersistentNodeCapabilities {
    fn default() -> Self {
        Self {
            producer_metadata: Some(LOCAL_METADATA_CAPABILITY),
            importer_metadata: Some(LOCAL_METADATA_CAPABILITY),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistentLiveNodePaths {
    pub controller: PathBuf,
    pub canonical: PathBuf,
    pub bmm: PathBuf,
}

impl PersistentLiveNodePaths {
    pub fn new(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref();
        Self {
            controller: root.join("controller.json"),
            canonical: root.join("canonical.json"),
            bmm: root.join("bmm.json"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistentNodeRecovery {
    pub canonical: Option<CommitOutcome>,
    pub candidate_registrations: Vec<Hash32>,
}

/// Project-owned durable state used by the assembled canonical-tree runtime.
///
/// Unlike `PersistentLiveNode`, this core cannot stage, import, or unwind Reth
/// directly. The daemon must execute the returned tree plan through Reth's
/// payload/fork-choice machinery and may finalize it only after durable-root
/// verification succeeds.
pub struct TreeLiveNodeCore {
    bmm: BmmStore,
    canonical: CanonicalCoordinator,
    controller: JournalStore,
}

pub struct PreparedRethParentTreeV1 {
    pub plan: ParentTreePlanV1,
    pub executed: Option<ExecutedBlock>,
}

pub struct DatabasePersistedParentTreeV1 {
    pub prepared: PreparedRethParentTreeV1,
    pub marker: Option<TreeCrashMarkerStoreV1>,
}

pub struct CompleteRethParentConnectRequestV1<'a, D, F, P, Pool, Rpc> {
    pub tree: RethParentConnectRequestV1<'a, D, F>,
    pub provider: &'a P,
    pub pool: &'a Pool,
    pub rpc_head: Rpc,
}

pub struct PreparedParentReplacementTreeV1 {
    pub mutation: CanonicalMutation,
    pub transitions: Vec<Transition>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalForkchoiceV1 {
    pub head: B256,
    pub safe: B256,
    pub finalized: B256,
    pub ancestry_newest_to_oldest: Vec<B256>,
}

#[derive(Debug, Error)]
pub enum ParentTreeExecutionError {
    #[error("tree node preparation failed: {0}")]
    Node(#[from] PersistentLiveNodeError),
    #[error("Reth tree execution failed: {0}")]
    Reth(#[from] RethTreeTransitionError),
    #[error("fork-choice preparation failed: {0}")]
    Forkchoice(#[from] PayloadIngressError),
    #[error("canonical tree coordination failed: {0}")]
    Tree(#[from] TreeCoordinatorError),
    #[error("canonical consumer observation failed: {0}")]
    Observation(String),
}

/// Reads every live canonical consumer needed by the final crash-marker
/// oracle. The provider and txpool values are queried here; callers cannot
/// substitute the expected head for either of them. `rpc_head` must perform a
/// real RPC read (normally `eth_getBlockByNumber("latest", false)`) and the
/// notification tips are accepted only after the tree driver has matched both
/// exact Reth notification streams.
pub struct CanonicalConvergenceRequestV1<'a, P, Pool, Rpc, D> {
    pub core: &'a TreeLiveNodeCore,
    pub database: &'a D,
    pub provider: &'a P,
    pub pool: &'a Pool,
    pub marker: &'a TreeCrashMarkerStoreV1,
    pub notification: CanonicalTipV1,
    pub persisted: CanonicalTipV1,
    pub rpc_head: Rpc,
}

pub fn observe_canonical_convergence_v1<P, Pool, Rpc, RpcError, D>(
    request: CanonicalConvergenceRequestV1<'_, P, Pool, Rpc, D>,
) -> Result<CanonicalConvergenceV1, ParentTreeExecutionError>
where
    D: CanonicalDatabase,
    D::Error: Display,
    P: BlockNumReader + BlockHashReader + HeaderProvider,
    P::Header: BlockHeader,
    Pool: TransactionPool,
    Rpc: FnOnce() -> Result<CanonicalHead, RpcError>,
    RpcError: Display,
{
    let CanonicalConvergenceRequestV1 {
        core,
        database,
        provider,
        pool,
        marker,
        notification,
        persisted,
        rpc_head,
    } = request;
    if marker.marker().phase != TreeCrashPhaseV1::ControllerAndSidecarCommitted {
        return Err(ParentTreeExecutionError::Observation(
            "controller/sidecar commit is not durable".into(),
        ));
    }
    let expected = marker.marker().after.clone();
    let database = database
        .canonical_head()
        .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?;
    let number = provider
        .last_block_number()
        .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?;
    let hash = provider
        .block_hash(number)
        .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?
        .ok_or_else(|| {
            ParentTreeExecutionError::Observation("provider head hash missing".into())
        })?;
    let header = provider
        .header_by_number(number)
        .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?
        .ok_or_else(|| {
            ParentTreeExecutionError::Observation("provider head header missing".into())
        })?;
    let provider = CanonicalHead {
        hash: hash.0,
        number,
        state_root: header.state_root().0,
        receipts_root: header.receipts_root().0,
    };
    let rpc =
        rpc_head().map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?;
    let pool_info = pool.block_info();
    let txpool = CanonicalTipV1 {
        hash: pool_info.last_seen_block_hash.0,
        number: pool_info.last_seen_block_number,
    };
    let sidecar = CanonicalTipV1::from(core.canonical().canonical_head());
    let controller_head = core.controller().journal().core().canonical_evm_head;
    let controller = if controller_head == Some(sidecar.hash)
        || (controller_head.is_none() && sidecar.number == 0)
    {
        sidecar
    } else {
        return Err(ParentTreeExecutionError::Observation(
            "controller canonical head differs from sidecar".into(),
        ));
    };
    let controller_commitment = core
        .controller()
        .journal()
        .commitment()
        .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?;
    Ok(CanonicalConvergenceV1 {
        expected,
        database,
        provider,
        rpc,
        notification,
        persisted,
        txpool,
        controller,
        sidecar,
        expected_controller_generation: marker.marker().controller_after.generation,
        controller_generation: core.controller().generation(),
        expected_controller_commitment: marker.marker().controller_after.commitment,
        controller_commitment,
    })
}

pub struct RethParentConnectRequestV1<'a, D, F> {
    pub database: &'a D,
    pub parent: ParentRecord,
    pub marker_path: &'a Path,
    pub tree: &'a RethCanonicalTreePortV1,
    pub notification_state:
        &'a reth_chain_state::CanonicalInMemoryState<reth_ethereum::EthPrimitives>,
    pub notifications: &'a mut CanonStateNotifications<reth_ethereum::EthPrimitives>,
    pub persisted: &'a mut PersistedBlockNotifications,
    pub notification_timeout: Duration,
    pub verify_database: F,
}

pub struct DatabasePersistedParentUnwindV1 {
    pub prepared: PreparedParentReplacementTreeV1,
    pub marker: TreeCrashMarkerStoreV1,
}

pub struct RethParentUnwindRequestV1<'a, D, F> {
    pub database: &'a D,
    pub disconnects: &'a [(Hash32, Vec<u8>)],
    pub replacement: &'a [ParentRecord],
    pub unwind_target: CanonicalHead,
    pub marker_path: &'a Path,
    pub tree: &'a RethCanonicalTreePortV1,
    pub notification_state:
        &'a reth_chain_state::CanonicalInMemoryState<reth_ethereum::EthPrimitives>,
    pub notifications: &'a mut CanonStateNotifications<reth_ethereum::EthPrimitives>,
    pub persisted: &'a mut PersistedBlockNotifications,
    pub ancestor: RethForkchoiceStepV1,
    pub notification_timeout: Duration,
    pub verify_database: F,
}

/// Reconstructs the exact old canonical suffix and target block needed by
/// Reth's reorg notification. Every non-genesis block is re-executed from its
/// persisted candidate bytes; genesis is read from the live provider.
pub fn prepare_reth_unwind_forkchoice_v1<N, R, P>(
    core: &TreeLiveNodeCore,
    rehydrator: &mut R,
    provider: &P,
    target: &CanonicalHead,
) -> Result<RethForkchoiceStepV1, ParentTreeExecutionError>
where
    N: ProviderNodeTypes<Primitives = reth_ethereum::EthPrimitives>,
    R: RethExecutedBlockRehydrator<N>,
    P: BlockReader<Block = Block>,
{
    let canonical = core.canonical().canonical_blocks();
    let target_index = canonical
        .iter()
        .position(|record| record.head == *target)
        .ok_or_else(|| {
            ParentTreeExecutionError::Observation("unwind target is not canonical".into())
        })?;
    let rehydrate = |rehydrator: &mut R,
                     hash: Hash32|
     -> Result<
        ExecutedBlock<reth_ethereum::EthPrimitives>,
        ParentTreeExecutionError,
    > {
        let candidate = core.bmm().candidate(hash).ok_or_else(|| {
            ParentTreeExecutionError::Observation("canonical candidate bytes are missing".into())
        })?;
        rehydrator
            .rehydrate(candidate)
            .map(|result| result.executed)
            .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))
    };
    let target_executed = if target.number == 0 {
        let block = provider
            .block_by_hash(B256::from(target.hash))
            .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?
            .ok_or_else(|| {
                ParentTreeExecutionError::Observation("genesis block is missing".into())
            })?;
        let recovered = SealedBlock::seal_slow(block)
            .try_recover()
            .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?;
        ExecutedBlock::new(
            Arc::new(recovered),
            Arc::new(BlockExecutionOutput::default()),
            ComputedTrieData::default(),
        )
    } else {
        rehydrate(rehydrator, target.hash)?
    };
    let mut old = Vec::with_capacity(canonical.len().saturating_sub(target_index + 1));
    for record in &canonical[target_index + 1..] {
        old.push(rehydrate(rehydrator, record.head.hash)?);
    }
    if old.is_empty() {
        return Err(ParentTreeExecutionError::Observation(
            "unwind has no canonical descendants".into(),
        ));
    }
    let mut ancestry_newest_to_oldest = canonical[..=target_index]
        .iter()
        .rev()
        .map(|record| B256::from(record.head.hash))
        .collect::<Vec<_>>();
    if ancestry_newest_to_oldest.is_empty() {
        ancestry_newest_to_oldest.push(B256::from(target.hash));
    }
    let target_hash = B256::from(target.hash);
    let prevalidated = PrevalidatedForkchoiceV1::new(
        ForkchoiceState {
            head_block_hash: target_hash,
            safe_block_hash: target_hash,
            finalized_block_hash: target_hash,
        },
        target_hash,
        &ancestry_newest_to_oldest,
    )?;
    let expected_notification = NewCanonicalChain::Reorg {
        new: vec![target_executed],
        old,
    }
    .to_chain_notification();
    Ok(RethForkchoiceStepV1 {
        prevalidated,
        expected_notification,
    })
}

pub struct CompleteRethParentUnwindRequestV1<'a, D, F, P, Pool, Rpc> {
    pub tree: RethParentUnwindRequestV1<'a, D, F>,
    pub provider: &'a P,
    pub pool: &'a Pool,
    pub rpc_head: Rpc,
}

/// Executes one fresh linear authenticated parent record through Reth's public
/// payload and fork-choice machinery, stopping only after the exact block is
/// durable. Project-owned controller/sidecar finalization remains explicit.
pub async fn execute_reth_parent_connect_v1<N, R, D, F>(
    core: &mut TreeLiveNodeCore,
    rehydrator: &mut R,
    request: RethParentConnectRequestV1<'_, D, F>,
) -> Result<DatabasePersistedParentTreeV1, ParentTreeExecutionError>
where
    N: ProviderNodeTypes<Primitives = reth_ethereum::EthPrimitives>,
    R: RethExecutedBlockRehydrator<N>,
    D: CanonicalDatabase,
    F: Fn() -> bool,
{
    let RethParentConnectRequestV1 {
        database,
        parent,
        marker_path,
        tree,
        notification_state,
        notifications,
        persisted,
        notification_timeout,
        verify_database,
    } = request;
    let prepared = core.prepare_reth_parent(rehydrator, parent)?;
    let mut marker = core.create_parent_tree_marker(database, marker_path, &prepared)?;
    let Some(marker_store) = marker.as_mut() else {
        return Ok(DatabasePersistedParentTreeV1 { prepared, marker });
    };
    let executed = prepared
        .executed
        .as_ref()
        .expect("marker creation proves executed payload")
        .clone();
    let candidate_hash = executed.recovered_block().hash();
    let current_forkchoice = core.forkchoice()?;
    let mut ancestry_newest_to_oldest = Vec::with_capacity(
        current_forkchoice
            .ancestry_newest_to_oldest
            .len()
            .saturating_add(1),
    );
    ancestry_newest_to_oldest.push(candidate_hash);
    ancestry_newest_to_oldest.extend(current_forkchoice.ancestry_newest_to_oldest);
    let prevalidated = PrevalidatedForkchoiceV1::new(
        ForkchoiceState {
            head_block_hash: candidate_hash,
            safe_block_hash: current_forkchoice.safe,
            finalized_block_hash: current_forkchoice.finalized,
        },
        candidate_hash,
        &ancestry_newest_to_oldest,
    )?;
    let expected_notification = NewCanonicalChain::Commit {
        new: vec![executed.clone()],
    }
    .to_chain_notification();
    drive_reth_tree_transition_v1(
        tree,
        RethTreeTransitionRequestV1 {
            notification_state,
            notifications,
            persisted,
            marker: marker_store,
            executed_payloads: &[(executed, U256::ZERO)],
            ancestor: None,
            target: Some(RethForkchoiceStepV1 {
                prevalidated,
                expected_notification,
            }),
            notification_timeout,
            verify_database,
        },
    )
    .await?;
    Ok(DatabasePersistedParentTreeV1 { prepared, marker })
}

/// Completes the full Reth-first parent-connect protocol. BMM acceptance and
/// marker deletion occur only after durable database import, atomic
/// controller/sidecar commit, and observation of every canonical consumer.
pub async fn complete_reth_parent_connect_v1<N, R, D, F, P, Pool, Rpc, RpcError>(
    core: &mut TreeLiveNodeCore,
    rehydrator: &mut R,
    request: CompleteRethParentConnectRequestV1<'_, D, F, P, Pool, Rpc>,
) -> Result<ParentAcceptance, ParentTreeExecutionError>
where
    N: ProviderNodeTypes<Primitives = reth_ethereum::EthPrimitives>,
    R: RethExecutedBlockRehydrator<N>,
    D: CanonicalDatabase,
    D::Error: Display,
    F: Fn() -> bool,
    P: BlockNumReader + BlockHashReader + HeaderProvider,
    P::Header: BlockHeader,
    Pool: TransactionPool,
    Rpc: FnOnce() -> Result<CanonicalHead, RpcError>,
    RpcError: Display,
{
    let CompleteRethParentConnectRequestV1 {
        tree,
        provider,
        pool,
        rpc_head,
    } = request;
    let database = tree.database;
    let persisted = execute_reth_parent_connect_v1::<N, R, D, F>(core, rehydrator, tree).await?;
    let DatabasePersistedParentTreeV1 { prepared, marker } = persisted;
    let ParentTreePlanV1::Canonicalize(plan) = prepared.plan else {
        return Ok(match prepared.plan {
            ParentTreePlanV1::NoCommitment => ParentAcceptance::NoCommitment,
            ParentTreePlanV1::MissingCandidate { candidate_hash } => {
                ParentAcceptance::MissingCandidate { candidate_hash }
            }
            ParentTreePlanV1::Canonicalize(_) => unreachable!(),
        });
    };
    let mut marker = marker.ok_or_else(|| {
        ParentTreeExecutionError::Observation("canonical plan is missing crash marker".into())
    })?;
    let outcome = core.commit_after_external_database(database, plan.mutation, plan.transitions)?;
    marker.record(crate::tree_coordinator::TreeEvidenceV1::ControllerAndSidecarCommitted)?;
    let tip = CanonicalTipV1::from(&marker.marker().after);
    let observation = observe_canonical_convergence_v1(CanonicalConvergenceRequestV1 {
        core,
        database,
        provider,
        pool,
        marker: &marker,
        notification: tip,
        persisted: tip,
        rpc_head,
    })?;
    marker.verify_and_record_convergence(&observation)?;
    let operation_id = marker.marker().operation_id;
    core.finish_parent(plan.candidate_hash, plan.parent_hash)?;
    marker.clear(operation_id)?;
    Ok(ParentAcceptance::Canonicalized(outcome))
}

pub async fn execute_reth_parent_unwind_v1<D, F>(
    core: &mut TreeLiveNodeCore,
    request: RethParentUnwindRequestV1<'_, D, F>,
) -> Result<DatabasePersistedParentUnwindV1, ParentTreeExecutionError>
where
    D: CanonicalDatabase,
    F: Fn() -> bool,
{
    let RethParentUnwindRequestV1 {
        database,
        disconnects,
        replacement,
        unwind_target,
        marker_path,
        tree,
        notification_state,
        notifications,
        persisted,
        ancestor,
        notification_timeout,
        verify_database,
    } = request;
    let prepared = core.prepare_parent_replacement(disconnects, replacement, unwind_target)?;
    let mut marker = core.create_parent_unwind_marker(database, marker_path, &prepared)?;
    drive_reth_tree_transition_v1(
        tree,
        RethTreeTransitionRequestV1 {
            notification_state,
            notifications,
            persisted,
            marker: &mut marker,
            executed_payloads: &[],
            ancestor: Some(ancestor),
            target: None,
            notification_timeout,
            verify_database,
        },
    )
    .await?;
    Ok(DatabasePersistedParentUnwindV1 { prepared, marker })
}

/// Completes an authenticated parent replacement's unwind half. Replacement
/// records may be connected only after this returns; failures leave the crash
/// marker intact and never clear authenticated pending stream evidence.
pub async fn complete_reth_parent_unwind_v1<D, F, P, Pool, Rpc, RpcError>(
    core: &mut TreeLiveNodeCore,
    request: CompleteRethParentUnwindRequestV1<'_, D, F, P, Pool, Rpc>,
) -> Result<CommitOutcome, ParentTreeExecutionError>
where
    D: CanonicalDatabase,
    D::Error: Display,
    F: Fn() -> bool,
    P: BlockNumReader + BlockHashReader + HeaderProvider,
    P::Header: BlockHeader,
    Pool: TransactionPool,
    Rpc: FnOnce() -> Result<CanonicalHead, RpcError>,
    RpcError: Display,
{
    let CompleteRethParentUnwindRequestV1 {
        tree,
        provider,
        pool,
        rpc_head,
    } = request;
    let database = tree.database;
    let persisted = execute_reth_parent_unwind_v1(core, tree).await?;
    let DatabasePersistedParentUnwindV1 {
        prepared,
        mut marker,
    } = persisted;
    let outcome =
        core.commit_after_external_database(database, prepared.mutation, prepared.transitions)?;
    marker.record(crate::tree_coordinator::TreeEvidenceV1::ControllerAndSidecarCommitted)?;
    let tip = CanonicalTipV1::from(&marker.marker().after);
    let observation = observe_canonical_convergence_v1(CanonicalConvergenceRequestV1 {
        core,
        database,
        provider,
        pool,
        marker: &marker,
        notification: tip,
        persisted: tip,
        rpc_head,
    })?;
    marker.verify_and_record_convergence(&observation)?;
    let operation_id = marker.marker().operation_id;
    marker.clear(operation_id)?;
    Ok(outcome)
}

impl TreeLiveNodeCore {
    pub fn open<D: CanonicalDatabase>(
        database: &mut D,
        paths: &PersistentLiveNodePaths,
        manifest: &str,
    ) -> Result<(Self, PersistentNodeRecovery), PersistentLiveNodeError> {
        let mut controller =
            JournalStore::open(&paths.controller, manifest, crate::bmm::BMM_SIDECHAIN_SLOT)?;
        let (canonical, canonical_recovery) =
            CanonicalCoordinator::open(&paths.canonical, manifest, database, &mut controller)?;
        let (bmm, candidate_registrations) = BmmStore::open(&paths.bmm, manifest, &mut controller)?;
        Ok((
            Self {
                bmm,
                canonical,
                controller,
            },
            PersistentNodeRecovery {
                canonical: canonical_recovery,
                candidate_registrations,
            },
        ))
    }

    pub fn prepare_candidate(
        &mut self,
        candidate: PersistedCandidate,
    ) -> Result<crate::bmm::PrepareOutcome, PersistentLiveNodeError> {
        Ok(self
            .bmm
            .prepare_candidate(&mut self.controller, candidate)?)
    }

    pub fn ingest_candidate_package(
        &mut self,
        candidate: PersistedCandidate,
    ) -> Result<crate::bmm::PrepareOutcome, PersistentLiveNodeError> {
        Ok(self.bmm.ingest_candidate_package(candidate)?)
    }

    /// Derives Reth fork-choice labels exclusively from the durable canonical
    /// EVM chain and canonical BMM-parent depth. Genesis is always a valid
    /// floor; no post-genesis block is marked safe/finalized early.
    pub fn forkchoice(&self) -> Result<CanonicalForkchoiceV1, PersistentLiveNodeError> {
        derive_canonical_forkchoice_v1(&self.canonical, &self.controller)
            .map_err(PersistentLiveNodeError::Live)
    }

    pub async fn submit_bid<A: StockEnforcerBmm>(
        &mut self,
        adapter: &mut A,
        request: BidRequest,
    ) -> Result<Hash32, PersistentLiveNodeError> {
        Ok(
            LiveNodeDriver::submit_bid(&mut self.bmm, &mut self.controller, adapter, request)
                .await?,
        )
    }

    pub fn prepare_parent(
        &mut self,
        parent: ParentRecord,
        portal_requests: Vec<WithdrawalRequest>,
    ) -> Result<ParentTreePlanV1, PersistentLiveNodeError> {
        Ok(self.bmm.prepare_parent_tree_v1(
            &mut self.canonical,
            &mut self.controller,
            parent,
            portal_requests,
        )?)
    }

    /// Binds a fetched candidate to the exact authenticated controller witness,
    /// then rehydrates its bytes before any canonical parent or monetary
    /// mutation. The durable candidate/system-batch registration is deliberately
    /// first so an interrupted verifier can recover it exactly. No-commitment
    /// and missing-candidate parents never invoke Reth.
    pub fn prepare_reth_parent<N, R>(
        &mut self,
        rehydrator: &mut R,
        parent: ParentRecord,
    ) -> Result<PreparedRethParentTreeV1, PersistentLiveNodeError>
    where
        N: ProviderNodeTypes<Primitives = reth_ethereum::EthPrimitives>,
        R: RethExecutedBlockRehydrator<N>,
    {
        let preflight = self
            .bmm
            .register_and_preflight_parent(&mut self.controller, &parent)?;
        let rehydrated = match preflight {
            ParentPreflight::Ready { candidate_hash } => {
                let candidate = self
                    .bmm
                    .candidate(candidate_hash)
                    .cloned()
                    .ok_or(BmmError::InvalidCandidate)?;
                let rehydrated = rehydrator.rehydrate(&candidate).map_err(|error| {
                    PersistentLiveNodeError::Live(LiveNodeError::Rehydration(error.to_string()))
                })?;
                candidate
                    .validate_portal_requests(&rehydrated.portal_requests)
                    .map_err(|error| {
                        PersistentLiveNodeError::Live(LiveNodeError::Rehydration(error.to_string()))
                    })?;
                let recovered = rehydrated.executed.recovered_block();
                if recovered.hash().0 != candidate.block.head.hash
                    || recovered.number() != candidate.block.head.number
                    || recovered.parent_hash().0 != candidate.block.parent_hash
                    || recovered.state_root().0 != candidate.block.head.state_root
                    || recovered.receipts_root().0 != candidate.block.head.receipts_root
                {
                    return Err(PersistentLiveNodeError::Live(LiveNodeError::Rehydration(
                        "executed block differs from persisted candidate address".into(),
                    )));
                }
                Some(rehydrated)
            }
            ParentPreflight::NoCommitment | ParentPreflight::MissingCandidate { .. } => None,
        };
        let portal_requests = rehydrated
            .as_ref()
            .map(|result| result.portal_requests.clone())
            .unwrap_or_default();
        let plan = self.prepare_parent(parent, portal_requests)?;
        Ok(PreparedRethParentTreeV1 {
            plan,
            executed: rehydrated.map(|result| result.executed),
        })
    }

    pub fn finish_parent(
        &mut self,
        candidate_hash: Hash32,
        parent_hash: Hash32,
    ) -> Result<(), PersistentLiveNodeError> {
        Ok(self
            .bmm
            .finish_parent_tree_v1(candidate_hash, parent_hash)?)
    }

    pub fn prepare_parent_replacement(
        &self,
        disconnects: &[(Hash32, Vec<u8>)],
        replacement: &[ParentRecord],
        unwind_target: CanonicalHead,
    ) -> Result<PreparedParentReplacementTreeV1, PersistentLiveNodeError> {
        let (mutation, transitions) = self.bmm.prepare_parent_replacement_tree_v1(
            &self.controller,
            disconnects,
            replacement,
            unwind_target,
        )?;
        Ok(PreparedParentReplacementTreeV1 {
            mutation,
            transitions,
        })
    }

    /// Atomically replaces authenticated parent records when the replacement
    /// does not change the canonical EVM head. The Reth database and sidecar
    /// must already agree on that exact head; only the crash-consistent
    /// controller journal is mutated.
    pub fn commit_parent_replacement_without_evm_change<D: CanonicalDatabase>(
        &mut self,
        database: &D,
        disconnects: &[(Hash32, Vec<u8>)],
        replacement: &[ParentRecord],
        target: CanonicalHead,
    ) -> Result<CommitOutcome, PersistentLiveNodeError>
    where
        D::Error: Display,
    {
        if self.canonical.canonical_head() != &target
            || database.canonical_head().map_err(|error| {
                PersistentLiveNodeError::Live(LiveNodeError::Rehydration(error.to_string()))
            })? != target
        {
            return Err(PersistentLiveNodeError::Live(LiveNodeError::Rehydration(
                "no-op EVM replacement head is not durable".into(),
            )));
        }
        let prepared = self.prepare_parent_replacement(disconnects, replacement, target.clone())?;
        if prepared.mutation != (CanonicalMutation::Unwind { target }) {
            return Err(PersistentLiveNodeError::Live(LiveNodeError::Rehydration(
                "no-op EVM replacement produced a non-unwind mutation".into(),
            )));
        }
        self.controller.apply_batch(&prepared.transitions)?;
        Ok(CommitOutcome::Applied)
    }

    pub fn commit_after_external_database<D: CanonicalDatabase>(
        &mut self,
        database: &D,
        mutation: CanonicalMutation,
        transitions: Vec<Transition>,
    ) -> Result<CommitOutcome, PersistentLiveNodeError> {
        Ok(self.canonical.commit_after_external_database(
            database,
            &mut self.controller,
            mutation,
            transitions,
        )?)
    }

    pub fn preview_external_commit<D: CanonicalDatabase>(
        &mut self,
        database: &D,
        mutation: &CanonicalMutation,
        transitions: &[Transition],
    ) -> Result<ExternalCanonicalPreviewV1, PersistentLiveNodeError> {
        Ok(self.canonical.preview_external_commit(
            database,
            &mut self.controller,
            mutation,
            transitions,
        )?)
    }

    /// Persists the exact pre-Reth write-ahead marker. A caller may invoke
    /// payload insertion or fork choice only after this returns successfully.
    pub fn create_parent_tree_marker<D: CanonicalDatabase>(
        &mut self,
        database: &D,
        marker_path: impl AsRef<Path>,
        prepared: &PreparedRethParentTreeV1,
    ) -> Result<Option<TreeCrashMarkerStoreV1>, PersistentLiveNodeError> {
        let ParentTreePlanV1::Canonicalize(plan) = &prepared.plan else {
            if prepared.executed.is_some() {
                return Err(PersistentLiveNodeError::Live(LiveNodeError::Rehydration(
                    "noncanonical parent unexpectedly carried executed bytes".into(),
                )));
            }
            return Ok(None);
        };
        let executed = prepared.executed.as_ref().ok_or_else(|| {
            PersistentLiveNodeError::Live(LiveNodeError::Rehydration(
                "canonical parent is missing executed bytes".into(),
            ))
        })?;
        if executed.recovered_block().hash().0 != plan.candidate_hash {
            return Err(PersistentLiveNodeError::Live(LiveNodeError::Rehydration(
                "tree plan and executed hash differ".into(),
            )));
        }
        let preview = self.preview_external_commit(database, &plan.mutation, &plan.transitions)?;
        let transition_bytes = serde_json::to_vec(&plan.transitions).map_err(|error| {
            PersistentLiveNodeError::Live(LiveNodeError::Rehydration(error.to_string()))
        })?;
        let marker = PreparedTreeTransitionV1::prepare(
            TreeTransitionKindV1::Connect,
            TreeTransitionHeadsV1 {
                before: preview.before,
                ancestor: None,
                after: preview.after,
            },
            std::slice::from_ref(&plan.package),
            preview.controller_before,
            preview.controller_after,
            &transition_bytes,
        )?;
        Ok(Some(TreeCrashMarkerStoreV1::create_new(
            marker_path,
            marker,
        )?))
    }

    pub fn create_parent_unwind_marker<D: CanonicalDatabase>(
        &mut self,
        database: &D,
        marker_path: impl AsRef<Path>,
        prepared: &PreparedParentReplacementTreeV1,
    ) -> Result<TreeCrashMarkerStoreV1, PersistentLiveNodeError> {
        let preview =
            self.preview_external_commit(database, &prepared.mutation, &prepared.transitions)?;
        let transition_bytes = serde_json::to_vec(&prepared.transitions).map_err(|error| {
            PersistentLiveNodeError::Live(LiveNodeError::Rehydration(error.to_string()))
        })?;
        let marker = PreparedTreeTransitionV1::prepare(
            TreeTransitionKindV1::Unwind,
            TreeTransitionHeadsV1 {
                before: preview.before,
                ancestor: Some(preview.after.clone()),
                after: preview.after,
            },
            &[],
            preview.controller_before,
            preview.controller_after,
            &transition_bytes,
        )?;
        Ok(TreeCrashMarkerStoreV1::create_new(marker_path, marker)?)
    }

    pub const fn bmm(&self) -> &BmmStore {
        &self.bmm
    }

    pub const fn canonical(&self) -> &CanonicalCoordinator {
        &self.canonical
    }

    pub const fn controller(&self) -> &JournalStore {
        &self.controller
    }

    pub fn canonical_mut(&mut self) -> &mut CanonicalCoordinator {
        &mut self.canonical
    }

    pub fn controller_mut(&mut self) -> &mut JournalStore {
        &mut self.controller
    }
}

#[derive(Debug, Error)]
pub enum PersistentLiveNodeError {
    #[error("local producer/importer metadata capability is incompatible with metadata v3")]
    Capability,
    #[error("controller store failed: {0}")]
    Controller(#[from] JournalStoreError),
    #[error("canonical persistence failed: {0}")]
    Canonical(#[from] CanonicalPersistenceError),
    #[error("BMM persistence failed: {0}")]
    Bmm(#[from] BmmError),
    #[error("live import failed: {0}")]
    Live(#[from] LiveNodeError),
    #[error("canonical tree marker failed: {0}")]
    Tree(#[from] TreeCoordinatorError),
}

/// Fully assembled persistent node boundary. It owns the controller, BMM and
/// canonical coordinators while borrowing one real Reth provider factory for
/// both staging and canonical database commits.
pub struct PersistentLiveNode<'a, N>
where
    N: ProviderNodeTypes<
            Primitives = reth_ethereum::EthPrimitives,
            ChainSpec = reth_ethereum::chainspec::ChainSpec,
        > + 'static,
{
    bmm: BmmStore,
    canonical: CanonicalCoordinator,
    database: RethCanonicalDatabase<'a, N>,
    controller: JournalStore,
    stager: RethCandidateStager<
        N,
        EthereumExecutedBlockRehydrator<'a, reth_ethereum::provider::ProviderFactory<N>>,
    >,
}

impl<'a, N> PersistentLiveNode<'a, N>
where
    N: ProviderNodeTypes<
            Primitives = reth_ethereum::EthPrimitives,
            ChainSpec = reth_ethereum::chainspec::ChainSpec,
        > + 'static,
{
    pub fn open(
        factory: &'a reth_ethereum::provider::ProviderFactory<N>,
        paths: &PersistentLiveNodePaths,
        manifest: &str,
        environment: BlockEnvironmentConfigV1,
    ) -> Result<(Self, PersistentNodeRecovery), PersistentLiveNodeError> {
        Self::open_with_capabilities(
            factory,
            paths,
            manifest,
            environment,
            PersistentNodeCapabilities::default(),
        )
    }

    pub fn open_with_capabilities(
        factory: &'a reth_ethereum::provider::ProviderFactory<N>,
        paths: &PersistentLiveNodePaths,
        manifest: &str,
        environment: BlockEnvironmentConfigV1,
        capabilities: PersistentNodeCapabilities,
    ) -> Result<(Self, PersistentNodeRecovery), PersistentLiveNodeError> {
        if metadata_compatibility(MetadataCompatibilityInput {
            producer_capability: capabilities.producer_metadata,
            importer_capability: capabilities.importer_metadata,
            candidate_version: None,
            canonical_record_version: None,
            genesis: true,
        }) != MetadataCompatibility::AcceptGenesis
        {
            return Err(PersistentLiveNodeError::Capability);
        }

        let mut controller =
            JournalStore::open(&paths.controller, manifest, crate::bmm::BMM_SIDECHAIN_SLOT)?;
        let mut database = RethCanonicalDatabase::new(factory);
        let (canonical, canonical_recovery) =
            CanonicalCoordinator::open(&paths.canonical, manifest, &mut database, &mut controller)?;
        let (bmm, candidate_registrations) = BmmStore::open(&paths.bmm, manifest, &mut controller)?;
        let stager =
            RethCandidateStager::new(EthereumExecutedBlockRehydrator::new(factory, environment));
        Ok((
            Self {
                bmm,
                canonical,
                database,
                controller,
                stager,
            },
            PersistentNodeRecovery {
                canonical: canonical_recovery,
                candidate_registrations,
            },
        ))
    }

    pub fn prepare_candidate(
        &mut self,
        candidate: PersistedCandidate,
    ) -> Result<crate::bmm::PrepareOutcome, PersistentLiveNodeError> {
        Ok(self
            .bmm
            .prepare_candidate(&mut self.controller, candidate)?)
    }

    pub async fn submit_bid<A: StockEnforcerBmm>(
        &mut self,
        adapter: &mut A,
        request: BidRequest,
    ) -> Result<Hash32, PersistentLiveNodeError> {
        Ok(
            LiveNodeDriver::submit_bid(&mut self.bmm, &mut self.controller, adapter, request)
                .await?,
        )
    }

    pub fn accept_parent(
        &mut self,
        parent: ParentRecord,
    ) -> Result<ParentAcceptance, PersistentLiveNodeError> {
        Ok(LiveNodeDriver::accept_parent(
            &mut self.bmm,
            &mut self.canonical,
            &mut self.database,
            &mut self.controller,
            &mut self.stager,
            parent,
        )?)
    }

    pub fn replace_parent_branch(
        &mut self,
        disconnects: &[(Hash32, Vec<u8>)],
        replacement: &[ParentRecord],
        unwind_target: CanonicalHead,
    ) -> Result<CommitOutcome, PersistentLiveNodeError> {
        Ok(self.bmm.replace_parent_branch(
            &mut self.canonical,
            &mut self.database,
            &mut self.controller,
            disconnects,
            replacement,
            unwind_target,
        )?)
    }

    pub const fn bmm(&self) -> &BmmStore {
        &self.bmm
    }

    pub const fn canonical(&self) -> &CanonicalCoordinator {
        &self.canonical
    }

    pub const fn controller(&self) -> &JournalStore {
        &self.controller
    }
}

/// Thin assembly driver used by the future node binary. Every mutating method
/// delegates to the durable BMM/canonical coordinators.
pub struct LiveNodeDriver;

impl LiveNodeDriver {
    /// Submits a bid through the stock enforcer only after the exact intent is
    /// durable. Any transport error leaves `BidState::Submitting`, making an
    /// automatic retry fail closed after restart.
    pub async fn submit_bid<A: StockEnforcerBmm>(
        bmm: &mut BmmStore,
        controller: &mut JournalStore,
        adapter: &mut A,
        request: BidRequest,
    ) -> Result<Hash32, LiveNodeError> {
        match bmm.begin_bid(controller, request.clone())? {
            BidIntentOutcome::AlreadySubmitted {
                parent_transaction_id,
            } => return Ok(parent_transaction_id),
            BidIntentOutcome::Ready => {}
        }
        let transaction_id = adapter.submit_bid(&request).await?;
        bmm.complete_bid(request.candidate_hash, transaction_id)?;
        Ok(transaction_id)
    }

    /// Rehydrates and stages exact persisted bytes before asking the BMM
    /// coordinator to import a committed candidate. Missing or non-committing
    /// parent blocks are recorded without invoking the rehydrator.
    pub fn accept_parent<D, S>(
        bmm: &mut BmmStore,
        canonical: &mut CanonicalCoordinator,
        database: &mut D,
        controller: &mut JournalStore,
        stager: &mut S,
        parent: ParentRecord,
    ) -> Result<ParentAcceptance, LiveNodeError>
    where
        D: CanonicalDatabase,
        S: CandidateImportStager<D>,
    {
        let portal_requests = if let ParentPreflight::Ready { candidate_hash } =
            bmm.preflight_parent(controller, &parent)?
        {
            let candidate = bmm
                .candidate(candidate_hash)
                .cloned()
                .ok_or(BmmError::InvalidCandidate)?;
            stager
                .rehydrate_and_stage(database, &candidate)
                .map_err(|error| LiveNodeError::Rehydration(error.to_string()))?
                .portal_requests
        } else {
            Vec::new()
        };
        Ok(bmm.accept_parent_with_portal_requests(
            canonical,
            database,
            controller,
            parent,
            portal_requests,
        )?)
    }

    /// Returns honest BMM-parent-depth finality for a canonical EVM block.
    /// Removed/reorged blocks and malformed depth relations fail closed.
    pub fn finality(
        controller: &JournalStore,
        evm_hash: Hash32,
    ) -> Result<FinalityStatus, LiveNodeError> {
        if BMM_FINALIZED_PARENT_DEPTH < BMM_SAFE_PARENT_DEPTH {
            return Err(LiveNodeError::InvalidFinality);
        }
        if !is_canonical_evm_block(controller, evm_hash) {
            return Err(LiveNodeError::NonCanonicalBlock);
        }
        let core = controller.journal().core();
        let candidate = core
            .candidates
            .get(&hex::encode(evm_hash))
            .ok_or(LiveNodeError::NonCanonicalBlock)?;
        let anchor = core
            .parents
            .iter()
            .rev()
            .find(|parent| {
                parent.bmm_commitment == Some(evm_hash)
                    && parent.previous_hash == candidate.parent_anchor
            })
            .ok_or(LiveNodeError::MissingCanonicalAnchor)?;
        let tip = core
            .parents
            .last()
            .ok_or(LiveNodeError::MissingCanonicalAnchor)?;
        let parent_depth = tip
            .height
            .checked_sub(anchor.height)
            .ok_or(LiveNodeError::InvalidFinality)?;
        let status = FinalityStatus::from_depth(
            parent_depth,
            BMM_SAFE_PARENT_DEPTH,
            BMM_FINALIZED_PARENT_DEPTH,
        );
        if status.is_ethereum_pos_finality
            || status.safe_depth != BMM_SAFE_PARENT_DEPTH
            || status.finalized_depth != BMM_FINALIZED_PARENT_DEPTH
        {
            return Err(LiveNodeError::InvalidFinality);
        }
        Ok(status)
    }
}

fn derive_canonical_forkchoice_v1(
    canonical: &CanonicalCoordinator,
    controller: &JournalStore,
) -> Result<CanonicalForkchoiceV1, LiveNodeError> {
    let blocks = canonical.canonical_blocks();
    let genesis = blocks
        .first()
        .ok_or(LiveNodeError::MissingCanonicalAnchor)?;
    if genesis.head.number != 0 {
        return Err(LiveNodeError::InvalidFinality);
    }
    let mut safe = B256::from(genesis.head.hash);
    let mut finalized = safe;
    for block in blocks.iter().skip(1) {
        match LiveNodeDriver::finality(controller, block.head.hash)?.label {
            FinalityLabel::Latest => {}
            FinalityLabel::Safe => safe = B256::from(block.head.hash),
            FinalityLabel::FinalizedApplicationLabel => {
                safe = B256::from(block.head.hash);
                finalized = safe;
            }
        }
    }
    Ok(CanonicalForkchoiceV1 {
        head: B256::from(canonical.canonical_head().hash),
        safe,
        finalized,
        ancestry_newest_to_oldest: blocks
            .iter()
            .rev()
            .map(|block| B256::from(block.head.hash))
            .collect(),
    })
}

fn is_canonical_evm_block(controller: &JournalStore, target: Hash32) -> bool {
    let core = controller.journal().core();
    let Some(mut current) = core.canonical_evm_head else {
        return false;
    };
    let mut visited = BTreeSet::new();
    loop {
        if !visited.insert(current) {
            return false;
        }
        if current == target {
            return true;
        }
        let Some(candidate) = core.candidates.get(&hex::encode(current)) else {
            return false;
        };
        if candidate.parent_evm_hash == [0; 32] {
            return false;
        }
        current = candidate.parent_evm_hash;
    }
}

#[cfg(test)]
mod tests {
    use std::{fmt, fs, path::PathBuf};

    use drivechain_controller::journal::{CandidateRecord, HaltReason, ParentRecord, Transition};
    use drivechain_engine::ExecutionPlan;
    use drivechain_rpc::FinalityLabel;
    use drivechain_types::{DrivechainBlockSidecar, ParentEvent, SystemOperationBatch};
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        bmm::{BMM_METADATA_VERSION, BMM_SIDECAR_VERSION, BMM_SIDECHAIN_SLOT},
        canonical_persistence::{
            CanonicalBlockRecord, CanonicalHead, CanonicalMutation, CommitOutcome,
        },
    };

    #[derive(Debug)]
    struct FakeDatabaseError;

    impl fmt::Display for FakeDatabaseError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("fake database error")
        }
    }

    impl std::error::Error for FakeDatabaseError {}

    struct FakeDatabase {
        chain: Vec<CanonicalHead>,
        staged_hash: Option<Hash32>,
    }

    impl CanonicalDatabase for FakeDatabase {
        type Error = FakeDatabaseError;

        fn canonical_head(&self) -> Result<CanonicalHead, Self::Error> {
            Ok(self.chain.last().expect("genesis exists").clone())
        }

        fn apply_canonical_mutation(
            &mut self,
            mutation: &CanonicalMutation,
        ) -> Result<(), Self::Error> {
            match mutation {
                CanonicalMutation::Import { block } => {
                    assert_eq!(self.staged_hash.take(), Some(block.head.hash));
                    self.chain.push(block.head.clone());
                }
                CanonicalMutation::Unwind { target } => {
                    let keep = self
                        .chain
                        .iter()
                        .position(|head| head == target)
                        .expect("target exists")
                        + 1;
                    self.chain.truncate(keep);
                }
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeStager {
        calls: usize,
        fail: bool,
    }

    struct FakeEnforcer {
        calls: usize,
        result: Result<Hash32, AdapterError>,
    }

    impl StockEnforcerBmm for FakeEnforcer {
        fn submit_bid<'a>(&'a mut self, _: &'a BidRequest) -> BidFuture<'a> {
            self.calls += 1;
            let result = std::mem::replace(&mut self.result, Err(AdapterError::Unavailable));
            Box::pin(async move { result })
        }
    }

    impl CandidateImportStager<FakeDatabase> for FakeStager {
        type Error = &'static str;

        fn rehydrate_and_stage(
            &mut self,
            database: &mut FakeDatabase,
            candidate: &PersistedCandidate,
        ) -> Result<StagedCandidateImport, Self::Error> {
            self.calls += 1;
            if self.fail {
                return Err("injected missing candidate bytes");
            }
            candidate.validate().map_err(|_| "invalid candidate")?;
            database.staged_hash = Some(candidate.candidate.hash);
            Ok(StagedCandidateImport::default())
        }
    }

    struct Fixture {
        directory: PathBuf,
        controller: JournalStore,
        canonical: CanonicalCoordinator,
        bmm: BmmStore,
        database: FakeDatabase,
        genesis: CanonicalHead,
        anchor: ParentRecord,
        package: PersistedCandidate,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn work(value: u16) -> Hash32 {
        let mut result = [0_u8; 32];
        result[..2].copy_from_slice(&value.to_le_bytes());
        result
    }

    fn parent(
        hash: Hash32,
        previous_hash: Hash32,
        height: u32,
        cumulative_work: u16,
        commitment: Option<Hash32>,
    ) -> ParentRecord {
        ParentRecord {
            hash,
            previous_hash,
            height,
            timestamp: 1_750_000_000 + u64::from(height),
            cumulative_work: work(cumulative_work),
            bmm_commitment: commitment,
            events: Vec::<ParentEvent>::new(),
            ctip_after: None,
            raw_enforcer_response: vec![height as u8],
        }
    }

    fn package(
        genesis_hash: Hash32,
        parent_anchor: Hash32,
        controller: &JournalStore,
    ) -> PersistedCandidate {
        let batch = SystemOperationBatch {
            parent_hash: parent_anchor,
            operations: Vec::new(),
        };
        let execution_witness =
            crate::bmm::capture_candidate_execution_witness(controller, parent_anchor).unwrap();
        let withdrawal_root = execution_witness.pending_withdrawals_root().unwrap();
        let drivechain_root = drivechain_types::DrivechainMetadataV3 {
            slot: BMM_SIDECHAIN_SLOT,
            previous_parent_height: execution_witness.parent_anchor_height,
            previous_parent_hash: execution_witness.parent_anchor_hash,
            current_cursor: execution_witness.current_cursor,
            parent_events_root: execution_witness.parent_events_root,
            pending_withdrawals_root: withdrawal_root,
            candidate_execution_witness_root: execution_witness.root().unwrap(),
            active_m6id: None,
        }
        .drivechain_root();
        let sidecar = DrivechainBlockSidecar {
            protocol_version: BMM_SIDECAR_VERSION,
            parent_anchor,
            drivechain_root,
            system_operations_root: batch.root().unwrap(),
            withdrawal_root,
            active_m6id: None,
        };
        let bytes = vec![0xf9, 1, 0x41];
        PersistedCandidate {
            metadata_version: BMM_METADATA_VERSION,
            candidate: CandidateRecord {
                hash: [0x41; 32],
                parent_evm_hash: [0; 32],
                number: 1,
                parent_anchor,
                sidecar: sidecar.clone(),
            },
            block: CanonicalBlockRecord {
                metadata_version: Some(BMM_METADATA_VERSION),
                head: CanonicalHead {
                    hash: [0x41; 32],
                    number: 1,
                    state_root: [0x42; 32],
                    receipts_root: [0x43; 32],
                },
                parent_hash: genesis_hash,
                sidecar: Some(sidecar),
            },
            execution_plan: ExecutionPlan {
                batch,
                settlements: Vec::new(),
            },
            execution_witness,
            canonical_block_bytes_sha256: Sha256::digest(&bytes).into(),
            canonical_block_bytes: bytes,
        }
    }

    fn fixture(label: &str) -> Fixture {
        let directory =
            std::env::temp_dir().join(format!("evmdc-live-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let manifest = "live-node-v1";
        let mut controller = JournalStore::open(
            directory.join("controller.json"),
            manifest,
            BMM_SIDECHAIN_SLOT,
        )
        .unwrap();
        let anchor = parent([0x11; 32], [0; 32], 1, 1, None);
        controller
            .apply(Transition::ConnectParent {
                record: anchor.clone(),
            })
            .unwrap();
        let genesis = CanonicalHead {
            hash: [0x01; 32],
            number: 0,
            state_root: [0x02; 32],
            receipts_root: [0x03; 32],
        };
        let mut database = FakeDatabase {
            chain: vec![genesis.clone()],
            staged_hash: None,
        };
        let (canonical, recovery) = CanonicalCoordinator::open(
            directory.join("canonical.json"),
            manifest,
            &mut database,
            &mut controller,
        )
        .unwrap();
        assert_eq!(recovery, None);
        let (mut bmm, recovered) =
            BmmStore::open(directory.join("bmm.json"), manifest, &mut controller).unwrap();
        assert!(recovered.is_empty());
        let package = package(genesis.hash, anchor.hash, &controller);
        bmm.prepare_candidate(&mut controller, package.clone())
            .unwrap();
        Fixture {
            directory,
            controller,
            canonical,
            bmm,
            database,
            genesis,
            anchor,
            package,
        }
    }

    #[test]
    fn exact_commitment_rehydrates_before_atomic_import() {
        let mut fixture = fixture("import");
        let mut stager = FakeStager::default();
        let outcome = LiveNodeDriver::accept_parent(
            &mut fixture.bmm,
            &mut fixture.canonical,
            &mut fixture.database,
            &mut fixture.controller,
            &mut stager,
            parent(
                [0x12; 32],
                fixture.anchor.hash,
                2,
                2,
                Some(fixture.package.candidate.hash),
            ),
        )
        .unwrap();
        assert_eq!(
            outcome,
            ParentAcceptance::Canonicalized(CommitOutcome::Applied)
        );
        assert_eq!(stager.calls, 1);
        assert_eq!(
            fixture.canonical.canonical_head().hash,
            fixture.package.candidate.hash
        );
    }

    #[tokio::test]
    async fn bid_transport_failure_is_durable_and_never_automatically_retried() {
        let mut fixture = fixture("ambiguous-bid");
        let request = BidRequest {
            candidate_hash: fixture.package.candidate.hash,
            side_height: 1,
            value_parent_atomic: 7,
            previous_side_hash: [0; 32],
        };
        let mut first = FakeEnforcer {
            calls: 0,
            result: Err(AdapterError::Submission),
        };
        assert!(matches!(
            LiveNodeDriver::submit_bid(
                &mut fixture.bmm,
                &mut fixture.controller,
                &mut first,
                request.clone(),
            )
            .await,
            Err(LiveNodeError::Adapter(AdapterError::Submission))
        ));
        assert_eq!(first.calls, 1);
        assert!(matches!(
            fixture.bmm.bid_state(request.candidate_hash),
            Some(crate::bmm::BidState::Submitting { request: persisted }) if persisted == &request
        ));

        let (mut reopened, recovered) = BmmStore::open(
            fixture.directory.join("bmm.json"),
            "live-node-v1",
            &mut fixture.controller,
        )
        .unwrap();
        assert!(recovered.is_empty());
        let mut retry = FakeEnforcer {
            calls: 0,
            result: Ok([0x77; 32]),
        };
        assert!(matches!(
            LiveNodeDriver::submit_bid(
                &mut reopened,
                &mut fixture.controller,
                &mut retry,
                request,
            )
            .await,
            Err(LiveNodeError::Bmm(BmmError::AmbiguousBidSubmission))
        ));
        assert_eq!(retry.calls, 0);
    }

    #[tokio::test]
    async fn successful_stock_enforcer_bid_records_exact_transaction_id() {
        let mut fixture = fixture("successful-bid");
        let request = BidRequest {
            candidate_hash: fixture.package.candidate.hash,
            side_height: 1,
            value_parent_atomic: 9,
            previous_side_hash: [0; 32],
        };
        let transaction_id = [0x78; 32];
        let mut adapter = FakeEnforcer {
            calls: 0,
            result: Ok(transaction_id),
        };
        assert_eq!(
            LiveNodeDriver::submit_bid(
                &mut fixture.bmm,
                &mut fixture.controller,
                &mut adapter,
                request.clone(),
            )
            .await
            .unwrap(),
            transaction_id
        );
        assert_eq!(adapter.calls, 1);
        assert!(matches!(
            fixture.bmm.bid_state(request.candidate_hash),
            Some(crate::bmm::BidState::Submitted {
                request: persisted,
                parent_transaction_id,
            }) if persisted == &request && *parent_transaction_id == transaction_id
        ));

        let mut duplicate = FakeEnforcer {
            calls: 0,
            result: Err(AdapterError::Submission),
        };
        assert_eq!(
            LiveNodeDriver::submit_bid(
                &mut fixture.bmm,
                &mut fixture.controller,
                &mut duplicate,
                request.clone(),
            )
            .await
            .unwrap(),
            transaction_id
        );
        assert_eq!(duplicate.calls, 0);

        let mut changed_request = request;
        changed_request.value_parent_atomic += 1;
        assert!(matches!(
            LiveNodeDriver::submit_bid(
                &mut fixture.bmm,
                &mut fixture.controller,
                &mut duplicate,
                changed_request,
            )
            .await,
            Err(LiveNodeError::Bmm(BmmError::InvalidBid))
        ));
        assert_eq!(duplicate.calls, 0);
    }

    #[test]
    fn unavailable_rehydration_fails_before_parent_or_database_mutation() {
        let mut fixture = fixture("missing-bytes");
        let before_generation = fixture.controller.generation();
        let mut stager = FakeStager {
            calls: 0,
            fail: true,
        };
        let result = LiveNodeDriver::accept_parent(
            &mut fixture.bmm,
            &mut fixture.canonical,
            &mut fixture.database,
            &mut fixture.controller,
            &mut stager,
            parent(
                [0x13; 32],
                fixture.anchor.hash,
                2,
                2,
                Some(fixture.package.candidate.hash),
            ),
        );
        assert!(matches!(result, Err(LiveNodeError::Rehydration(_))));
        assert_eq!(stager.calls, 1);
        assert_eq!(fixture.controller.generation(), before_generation);
        assert_eq!(fixture.canonical.canonical_head(), &fixture.genesis);
        assert_eq!(fixture.database.staged_hash, None);
    }

    #[test]
    fn unknown_commitment_safe_halts_without_rehydration() {
        let mut fixture = fixture("unknown");
        let mut stager = FakeStager::default();
        let unknown = [0xee; 32];
        let outcome = LiveNodeDriver::accept_parent(
            &mut fixture.bmm,
            &mut fixture.canonical,
            &mut fixture.database,
            &mut fixture.controller,
            &mut stager,
            parent([0x14; 32], fixture.anchor.hash, 2, 2, Some(unknown)),
        )
        .unwrap();
        assert_eq!(
            outcome,
            ParentAcceptance::MissingCandidate {
                candidate_hash: unknown
            }
        );
        assert_eq!(stager.calls, 0);
        assert_eq!(
            fixture.controller.journal().core().halted,
            Some(HaltReason::MissingCandidateData {
                candidate_hash: unknown
            })
        );
        assert_eq!(fixture.canonical.canonical_head(), &fixture.genesis);
    }

    #[test]
    fn finality_is_parent_depth_only_and_rejects_noncanonical_blocks() {
        let mut fixture = fixture("finality");
        let mut stager = FakeStager::default();
        LiveNodeDriver::accept_parent(
            &mut fixture.bmm,
            &mut fixture.canonical,
            &mut fixture.database,
            &mut fixture.controller,
            &mut stager,
            parent(
                [0x15; 32],
                fixture.anchor.hash,
                2,
                2,
                Some(fixture.package.candidate.hash),
            ),
        )
        .unwrap();
        for height in 3..=8 {
            let previous_hash = fixture
                .controller
                .journal()
                .core()
                .parents
                .last()
                .unwrap()
                .hash;
            let next = parent(
                [u8::try_from(height).unwrap(); 32],
                previous_hash,
                height,
                u16::try_from(height).unwrap(),
                None,
            );
            LiveNodeDriver::accept_parent(
                &mut fixture.bmm,
                &mut fixture.canonical,
                &mut fixture.database,
                &mut fixture.controller,
                &mut stager,
                next,
            )
            .unwrap();
        }
        let status =
            LiveNodeDriver::finality(&fixture.controller, fixture.package.candidate.hash).unwrap();
        assert_eq!(status.parent_depth, 6);
        assert_eq!(status.label, FinalityLabel::Safe);
        assert!(!status.is_ethereum_pos_finality);
        let safe_forkchoice =
            derive_canonical_forkchoice_v1(&fixture.canonical, &fixture.controller).unwrap();
        assert_eq!(safe_forkchoice.head.0, fixture.package.candidate.hash);
        assert_eq!(safe_forkchoice.safe.0, fixture.package.candidate.hash);
        assert_eq!(safe_forkchoice.finalized.0, fixture.genesis.hash);
        for height in 9..=102 {
            let previous_hash = fixture
                .controller
                .journal()
                .core()
                .parents
                .last()
                .unwrap()
                .hash;
            let mut parent_hash = [0xaa; 32];
            parent_hash[0] = u8::try_from(height).unwrap();
            LiveNodeDriver::accept_parent(
                &mut fixture.bmm,
                &mut fixture.canonical,
                &mut fixture.database,
                &mut fixture.controller,
                &mut stager,
                parent(
                    parent_hash,
                    previous_hash,
                    height,
                    u16::try_from(height).unwrap(),
                    None,
                ),
            )
            .unwrap();
        }
        let finalized_forkchoice =
            derive_canonical_forkchoice_v1(&fixture.canonical, &fixture.controller).unwrap();
        assert_eq!(finalized_forkchoice.safe.0, fixture.package.candidate.hash);
        assert_eq!(
            finalized_forkchoice.finalized.0,
            fixture.package.candidate.hash
        );
        assert!(matches!(
            LiveNodeDriver::finality(&fixture.controller, [0xfe; 32]),
            Err(LiveNodeError::NonCanonicalBlock)
        ));
    }
}
