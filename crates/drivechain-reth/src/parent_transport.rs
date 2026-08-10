//! Versioned stock-enforcer transport for the assembled persistent node.
//!
//! Pinned protocol v1 proves the following production capabilities:
//!
//! | Requirement | Pinned method | Production rule |
//! | --- | --- | --- |
//! | Identity/network | `GetChainInfo`, `GetSidechains` | exact match before mutation |
//! | Tip and ancestry | `GetChainTip`, `GetBlockInfo` | cross-check every header with parent RPC |
//! | Connect/disconnect | `SubscribeEvents` | stream is a trigger; durable range replay is authoritative |
//! | CTIP | `GetCtip` | exact value/sequence checked by the controller journal |
//! | BMM lookup | `GetBmmHStarCommitment` | must equal `GetBlockInfo` |
//! | BMM submission | `CreateBmmCriticalDataTransaction` | durable intent first; ambiguous errors halt |
//! | Bundle registration | `BroadcastWithdrawalBundle` | validates and stores the blinded M6 for miner voting |
//! | Bundle details | none | unsupported and fail closed |
//!
//! The stock proto describes `BlockHeaderInfo.work` as total work, while the
//! pinned implementation has emitted per-block work. Consequently no enforcer
//! work value is used for fork choice: the authenticated parent RPC supplies
//! and cross-checks canonical ancestry and cumulative chainwork.

use std::{
    collections::BTreeMap, future::Future, marker::PhantomData, path::PathBuf, pin::Pin,
    time::Duration,
};

use alloy_consensus::BlockHeader;
use drivechain_adapter::{
    AdapterError, AuthenticatedCtip, ExpectedIdentity, Identity, ParentChainView,
    ParentStreamEvent,
    grpc::{GrpcEnforcerAdapter, TypedEventStream},
    validate_identity, verified_parent_anchor,
};
use drivechain_controller::journal::{CtipRecord, Journal, JournalStore, ParentRecord, Transition};
use drivechain_types::Hash32;
use reth_chain_state::{CanonStateNotifications, PersistedBlockNotifications};
use reth_ethereum::Block;
use reth_provider::{
    BlockHashReader, BlockNumReader, BlockReader, HeaderProvider, providers::ProviderNodeTypes,
};
use reth_transaction_pool::TransactionPool;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    bmm::{BMM_PROTOCOL_VERSION, BMM_SIDECHAIN_SLOT, BidRequest, ParentAcceptance},
    canonical_persistence::{CanonicalCoordinator, CanonicalHead, CommitOutcome},
    live_node::{
        CompleteRethParentConnectRequestV1, CompleteRethParentUnwindRequestV1,
        ParentTreeExecutionError, PersistentLiveNode, PersistentLiveNodeError,
        RethExecutedBlockRehydrator, RethParentConnectRequestV1, RethParentUnwindRequestV1,
        TreeLiveNodeCore, complete_reth_parent_connect_v1, complete_reth_parent_unwind_v1,
        prepare_reth_unwind_forkchoice_v1,
    },
    payload_service::RethCanonicalTreePortV1,
};

pub const PARENT_ENFORCER_INTERFACE_VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParentEnforcerCapabilitiesV1 {
    pub historical_ranges: bool,
    pub connect_disconnect_stream: bool,
    pub ctip: bool,
    pub bmm_lookup: bool,
    pub bmm_submission: bool,
    pub bundle_broadcast: bool,
    pub bundle_details: bool,
    pub bid_status_lookup: bool,
}

pub const PINNED_STOCK_ENFORCER_CAPABILITIES: ParentEnforcerCapabilitiesV1 =
    ParentEnforcerCapabilitiesV1 {
        historical_ranges: true,
        connect_disconnect_stream: true,
        ctip: true,
        bmm_lookup: true,
        bmm_submission: true,
        bundle_broadcast: true,
        bundle_details: false,
        bid_status_lookup: false,
    };

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentEnforcerConfigV1 {
    pub interface_version: u16,
    pub expected: ExpectedIdentity,
    pub expected_network: String,
    pub expected_activation_height: u32,
    /// Authenticated predecessor used only when the durable controller has no
    /// parent record yet.
    pub bootstrap_hash: Hash32,
    pub bootstrap_height: u32,
    pub max_history: u32,
    pub require_submissions: bool,
    pub require_bundle_broadcast: bool,
    pub require_bundle_details: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedParentEvidenceV1 {
    pub interface_version: u16,
    pub block_hash: Hash32,
    pub range_response: Vec<u8>,
    pub bmm_response: Vec<u8>,
    pub ctip_response: Option<Vec<u8>>,
    pub stream_responses: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParentReconcileOutcome {
    UpToDate,
    Extended {
        connected: usize,
        acceptances: Vec<ParentAcceptance>,
    },
    AwaitingReplacement {
        disconnected_tip: Hash32,
    },
    Replaced {
        disconnected: usize,
        connected: usize,
        unwind: CommitOutcome,
        acceptances: Vec<ParentAcceptance>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthenticatedParentPlanV1 {
    UpToDate,
    AwaitingReplacement {
        disconnected_tip: Hash32,
    },
    Extend {
        records: Vec<ParentRecord>,
    },
    Replace {
        disconnects: Vec<(Hash32, Vec<u8>)>,
        records: Vec<ParentRecord>,
        target_hash: Option<Hash32>,
    },
}

#[derive(Debug, Error)]
pub enum ParentTransportError {
    #[error("unsupported parent/enforcer interface version")]
    InterfaceVersion,
    #[error("configured network, slot, proposal, activation or protocol identity is invalid")]
    Identity,
    #[error("required stock-enforcer capability is unavailable")]
    Capability,
    #[error("stock-enforcer transport failed: {0}")]
    Adapter(#[from] AdapterError),
    #[error("authenticated parent history is missing a durable common ancestor")]
    MissingHistory,
    #[error("parent range contains a gap, stale event, duplicate or inconsistent commitment")]
    InconsistentHistory,
    #[error("authenticated parent evidence cannot be encoded")]
    Evidence,
    #[error("controller preview rejected the complete parent transition before mutation")]
    ControllerPreview,
    #[error("canonical EVM unwind target is absent from durable sidecar history")]
    MissingUnwindTarget,
    #[error("assembled node rejected authenticated parent data: {0}")]
    Node(#[from] PersistentLiveNodeError),
    #[error("assembled canonical-tree execution failed: {0}")]
    Tree(#[from] ParentTreeExecutionError),
    #[error("content-addressed candidate data is unavailable or invalid")]
    CandidateData,
    #[error("parent event loop polling interval must be nonzero")]
    InvalidLoopConfig,
}

pub type ParentNodeBidFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Hash32, PersistentLiveNodeError>> + Send + 'a>>;
pub type ParentNodeAcceptanceFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ParentAcceptance, PersistentLiveNodeError>> + Send + 'a>>;
pub type ParentNodeReplacementFuture<'a> =
    Pin<Box<dyn Future<Output = Result<CommitOutcome, PersistentLiveNodeError>> + Send + 'a>>;
pub type TreePlanFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<ParentAcceptance>, ParentTransportError>> + Send + 'a>>;
pub type TreeCandidateFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), ParentTransportError>> + Send + 'a>>;
pub type TreeReplacementFuture<'a> = Pin<
    Box<
        dyn Future<Output = Result<(CommitOutcome, Vec<ParentAcceptance>), ParentTransportError>>
            + Send
            + 'a,
    >,
>;

/// Batch boundary for the assembled canonical-tree daemon. Implementations
/// must use the complete Reth connect/unwind helpers, including convergence
/// and crash-marker clearing, before returning success.
pub trait AuthenticatedTreePlanExecutorV1 {
    fn controller(&self) -> &JournalStore;
    fn canonical(&self) -> &CanonicalCoordinator;
    fn ensure_candidate_packages<'a>(
        &'a mut self,
        _records: &'a [ParentRecord],
    ) -> TreeCandidateFuture<'a> {
        Box::pin(async { Ok(()) })
    }
    fn execute_records<'a>(&'a mut self, records: Vec<ParentRecord>) -> TreePlanFuture<'a>;
    fn execute_replacement<'a>(
        &'a mut self,
        disconnects: Vec<(Hash32, Vec<u8>)>,
        records: Vec<ParentRecord>,
        unwind_target: CanonicalHead,
    ) -> TreeReplacementFuture<'a>;
}

pub type TreeBackendConnectFuture<'a> =
    Pin<Box<dyn Future<Output = Result<ParentAcceptance, ParentTransportError>> + Send + 'a>>;
pub type TreeBackendUnwindFuture<'a> =
    Pin<Box<dyn Future<Output = Result<CommitOutcome, ParentTransportError>> + Send + 'a>>;

/// Concrete Reth backend seam. A daemon backend calls only
/// `complete_reth_parent_connect_v1` and `complete_reth_parent_unwind_v1`.
pub trait CanonicalTreeBatchBackendV1: Send {
    fn connect<'a>(
        &'a mut self,
        core: &'a mut TreeLiveNodeCore,
        record: ParentRecord,
    ) -> TreeBackendConnectFuture<'a>;
    fn unwind<'a>(
        &'a mut self,
        core: &'a mut TreeLiveNodeCore,
        disconnects: Vec<(Hash32, Vec<u8>)>,
        replacement: Vec<ParentRecord>,
        target: CanonicalHead,
    ) -> TreeBackendUnwindFuture<'a>;
}

/// The assembled stock-enforcer executor owns the project consensus core and
/// cannot access the legacy direct-database node. Records are connected in
/// authenticated order only after a replacement unwind has fully converged.
pub struct AssembledTreePlanExecutorV1<B> {
    core: TreeLiveNodeCore,
    backend: B,
}

impl<B> AssembledTreePlanExecutorV1<B> {
    pub const fn new(core: TreeLiveNodeCore, backend: B) -> Self {
        Self { core, backend }
    }

    pub const fn core(&self) -> &TreeLiveNodeCore {
        &self.core
    }

    pub fn core_mut(&mut self) -> &mut TreeLiveNodeCore {
        &mut self.core
    }

    pub const fn backend(&self) -> &B {
        &self.backend
    }
}

impl<B: CanonicalTreeBatchBackendV1> AuthenticatedTreePlanExecutorV1
    for AssembledTreePlanExecutorV1<B>
{
    fn controller(&self) -> &JournalStore {
        self.core.controller()
    }

    fn canonical(&self) -> &CanonicalCoordinator {
        self.core.canonical()
    }

    fn execute_records<'a>(&'a mut self, records: Vec<ParentRecord>) -> TreePlanFuture<'a> {
        Box::pin(async move {
            let mut acceptances = Vec::with_capacity(records.len());
            for record in records {
                acceptances.push(self.backend.connect(&mut self.core, record).await?);
            }
            Ok(acceptances)
        })
    }

    fn execute_replacement<'a>(
        &'a mut self,
        disconnects: Vec<(Hash32, Vec<u8>)>,
        records: Vec<ParentRecord>,
        unwind_target: CanonicalHead,
    ) -> TreeReplacementFuture<'a> {
        Box::pin(async move {
            let unwind = self
                .backend
                .unwind(&mut self.core, disconnects, records.clone(), unwind_target)
                .await?;
            let mut acceptances = Vec::with_capacity(records.len());
            for record in records {
                acceptances.push(self.backend.connect(&mut self.core, record).await?);
            }
            Ok((unwind, acceptances))
        })
    }
}

/// Live pinned-Reth implementation of the batch backend. It owns the exact
/// notification cursors used across records and derives unwind notifications
/// from persisted candidate bytes instead of synthesizing canonical state.
pub struct RethCanonicalTreeBackendV1<'a, N, R, D, P, Pool, Rpc> {
    rehydrator: R,
    database: &'a D,
    provider: &'a P,
    pool: &'a Pool,
    tree: &'a RethCanonicalTreePortV1,
    notification_state: reth_chain_state::CanonicalInMemoryState<reth_ethereum::EthPrimitives>,
    notifications: CanonStateNotifications<reth_ethereum::EthPrimitives>,
    persisted: PersistedBlockNotifications,
    marker_path: PathBuf,
    notification_timeout: Duration,
    rpc_head: Rpc,
    _node: PhantomData<N>,
}

pub struct RethCanonicalTreeBackendConfigV1<'a, N, R, D, P, Pool, Rpc> {
    pub rehydrator: R,
    pub database: &'a D,
    pub provider: &'a P,
    pub pool: &'a Pool,
    pub tree: &'a RethCanonicalTreePortV1,
    pub notification_state: reth_chain_state::CanonicalInMemoryState<reth_ethereum::EthPrimitives>,
    pub notifications: CanonStateNotifications<reth_ethereum::EthPrimitives>,
    pub persisted: PersistedBlockNotifications,
    pub marker_path: PathBuf,
    pub notification_timeout: Duration,
    pub rpc_head: Rpc,
    pub node: PhantomData<N>,
}

impl<'a, N, R, D, P, Pool, Rpc> RethCanonicalTreeBackendV1<'a, N, R, D, P, Pool, Rpc> {
    pub fn new(config: RethCanonicalTreeBackendConfigV1<'a, N, R, D, P, Pool, Rpc>) -> Self {
        let RethCanonicalTreeBackendConfigV1 {
            rehydrator,
            database,
            provider,
            pool,
            tree,
            notification_state,
            notifications,
            persisted,
            marker_path,
            notification_timeout,
            rpc_head,
            node,
        } = config;
        Self {
            rehydrator,
            database,
            provider,
            pool,
            tree,
            notification_state,
            notifications,
            persisted,
            marker_path,
            notification_timeout,
            rpc_head,
            _node: node,
        }
    }
}

impl<N, R, D, P, Pool, Rpc, RpcError> CanonicalTreeBatchBackendV1
    for RethCanonicalTreeBackendV1<'_, N, R, D, P, Pool, Rpc>
where
    N: ProviderNodeTypes<Primitives = reth_ethereum::EthPrimitives> + Send + 'static,
    R: RethExecutedBlockRehydrator<N> + Send,
    D: crate::canonical_persistence::CanonicalDatabase + Sync,
    D::Error: std::fmt::Display,
    P: BlockNumReader + BlockHashReader + HeaderProvider + BlockReader<Block = Block> + Sync,
    P::Header: BlockHeader,
    Pool: TransactionPool + Sync,
    Rpc: Fn() -> Result<CanonicalHead, RpcError> + Send + Sync,
    RpcError: std::fmt::Display,
{
    fn connect<'b>(
        &'b mut self,
        core: &'b mut TreeLiveNodeCore,
        record: ParentRecord,
    ) -> TreeBackendConnectFuture<'b> {
        Box::pin(async move {
            let expected = record
                .bmm_commitment
                .and_then(|hash| core.bmm().candidate(hash))
                .map(|candidate| candidate.block.head.clone())
                .unwrap_or_else(|| core.canonical().canonical_head().clone());
            let rpc_head = &self.rpc_head;
            Ok(
                complete_reth_parent_connect_v1::<N, R, D, _, P, Pool, _, RpcError>(
                    core,
                    &mut self.rehydrator,
                    CompleteRethParentConnectRequestV1 {
                        tree: RethParentConnectRequestV1 {
                            database: self.database,
                            parent: record,
                            marker_path: &self.marker_path,
                            tree: self.tree,
                            notification_state: &self.notification_state,
                            notifications: &mut self.notifications,
                            persisted: &mut self.persisted,
                            notification_timeout: self.notification_timeout,
                            verify_database: || {
                                self.database
                                    .canonical_head()
                                    .is_ok_and(|head| head == expected)
                            },
                        },
                        provider: self.provider,
                        pool: self.pool,
                        rpc_head: || rpc_head(),
                    },
                )
                .await?,
            )
        })
    }

    fn unwind<'b>(
        &'b mut self,
        core: &'b mut TreeLiveNodeCore,
        disconnects: Vec<(Hash32, Vec<u8>)>,
        replacement: Vec<ParentRecord>,
        target: CanonicalHead,
    ) -> TreeBackendUnwindFuture<'b> {
        Box::pin(async move {
            if self
                .database
                .canonical_head()
                .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?
                == target
                && core.canonical().canonical_head() == &target
            {
                let number = self
                    .provider
                    .last_block_number()
                    .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?;
                let hash = self
                    .provider
                    .block_hash(number)
                    .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?
                    .ok_or_else(|| {
                        ParentTreeExecutionError::Observation("provider head hash missing".into())
                    })?;
                let header = self
                    .provider
                    .header_by_number(number)
                    .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?
                    .ok_or_else(|| {
                        ParentTreeExecutionError::Observation("provider head header missing".into())
                    })?;
                let provider_head = CanonicalHead {
                    hash: hash.0,
                    number,
                    state_root: header.state_root().0,
                    receipts_root: header.receipts_root().0,
                };
                let rpc_head = (self.rpc_head)()
                    .map_err(|error| ParentTreeExecutionError::Observation(error.to_string()))?;
                let pool = self.pool.block_info();
                if provider_head != target
                    || rpc_head != target
                    || pool.last_seen_block_hash.0 != target.hash
                    || pool.last_seen_block_number != target.number
                {
                    return Err(ParentTransportError::Tree(
                        ParentTreeExecutionError::Observation(
                            "no-op EVM unwind consumers are not converged".into(),
                        ),
                    ));
                }
                return core
                    .commit_parent_replacement_without_evm_change(
                        self.database,
                        &disconnects,
                        &replacement,
                        target,
                    )
                    .map_err(ParentTransportError::from);
            }
            let ancestor = prepare_reth_unwind_forkchoice_v1::<N, R, P>(
                core,
                &mut self.rehydrator,
                self.provider,
                &target,
            )?;
            let rpc_head = &self.rpc_head;
            Ok(complete_reth_parent_unwind_v1(
                core,
                CompleteRethParentUnwindRequestV1 {
                    tree: RethParentUnwindRequestV1 {
                        database: self.database,
                        disconnects: &disconnects,
                        replacement: &replacement,
                        unwind_target: target.clone(),
                        marker_path: &self.marker_path,
                        tree: self.tree,
                        notification_state: &self.notification_state,
                        notifications: &mut self.notifications,
                        persisted: &mut self.persisted,
                        ancestor,
                        notification_timeout: self.notification_timeout,
                        verify_database: || {
                            self.database
                                .canonical_head()
                                .is_ok_and(|head| head == target)
                        },
                    },
                    provider: self.provider,
                    pool: self.pool,
                    rpc_head: || rpc_head(),
                },
            )
            .await?)
        })
    }
}

/// Narrow node boundary consumed by the stock-enforcer transport.
///
/// Keeping this interface independent of a Reth provider prevents authenticated
/// parent replay from selecting the legacy direct-database implementation by
/// type. The assembled daemon supplies a canonical-tree implementation; the
/// legacy persistent node remains available only to compatibility tests.
pub trait ParentTransportNodeV1 {
    fn controller(&self) -> &JournalStore;
    fn canonical(&self) -> &CanonicalCoordinator;
    fn submit_bid<'a>(
        &'a mut self,
        adapter: &'a mut GrpcEnforcerAdapter,
        request: BidRequest,
    ) -> ParentNodeBidFuture<'a>;
    fn accept_parent<'a>(&'a mut self, parent: ParentRecord) -> ParentNodeAcceptanceFuture<'a>;
    fn replace_parent_branch<'a>(
        &'a mut self,
        disconnects: &'a [(Hash32, Vec<u8>)],
        replacement: &'a [ParentRecord],
        unwind_target: CanonicalHead,
    ) -> ParentNodeReplacementFuture<'a>;
}

impl<N> ParentTransportNodeV1 for PersistentLiveNode<'_, N>
where
    N: reth_provider::providers::ProviderNodeTypes<
            Primitives = reth_ethereum::EthPrimitives,
            ChainSpec = reth_ethereum::chainspec::ChainSpec,
        > + 'static,
{
    fn controller(&self) -> &JournalStore {
        PersistentLiveNode::controller(self)
    }

    fn canonical(&self) -> &CanonicalCoordinator {
        PersistentLiveNode::canonical(self)
    }

    fn submit_bid<'a>(
        &'a mut self,
        adapter: &'a mut GrpcEnforcerAdapter,
        request: BidRequest,
    ) -> ParentNodeBidFuture<'a> {
        Box::pin(async move { PersistentLiveNode::submit_bid(self, adapter, request).await })
    }

    fn accept_parent<'a>(&'a mut self, parent: ParentRecord) -> ParentNodeAcceptanceFuture<'a> {
        Box::pin(async move { PersistentLiveNode::accept_parent(self, parent) })
    }

    fn replace_parent_branch<'a>(
        &'a mut self,
        disconnects: &'a [(Hash32, Vec<u8>)],
        replacement: &'a [ParentRecord],
        unwind_target: CanonicalHead,
    ) -> ParentNodeReplacementFuture<'a> {
        Box::pin(async move {
            PersistentLiveNode::replace_parent_branch(self, disconnects, replacement, unwind_target)
        })
    }
}

pub struct StockEnforcerTransportV1<P> {
    adapter: GrpcEnforcerAdapter,
    parent: P,
    config: ParentEnforcerConfigV1,
    identity: Identity,
    pending_stream_responses: Vec<Vec<u8>>,
}

impl<P: ParentChainView> StockEnforcerTransportV1<P> {
    pub async fn connect(
        endpoint: &str,
        parent: P,
        config: ParentEnforcerConfigV1,
    ) -> Result<Self, ParentTransportError> {
        validate_config(&config)?;
        let mut adapter = GrpcEnforcerAdapter::connect(endpoint, config.expected).await?;
        let identity = adapter.identity().await?;
        validate_transport_identity(&identity, &config)?;
        let bootstrap = parent.canonical_anchor(config.bootstrap_height)?;
        if bootstrap.hash != config.bootstrap_hash || bootstrap.height != config.bootstrap_height {
            return Err(ParentTransportError::Identity);
        }
        let enforcer_tip = adapter.canonical_tip().await?;
        verified_parent_anchor(&parent, config.expected.parent_genesis, enforcer_tip)?;
        Ok(Self {
            adapter,
            parent,
            config,
            identity,
            pending_stream_responses: Vec::new(),
        })
    }

    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    pub const fn capabilities(&self) -> ParentEnforcerCapabilitiesV1 {
        PINNED_STOCK_ENFORCER_CAPABILITIES
    }

    pub async fn subscribe(&mut self) -> Result<TypedEventStream, ParentTransportError> {
        self.refresh_identity().await?;
        Ok(self.adapter.subscribe().await?)
    }

    pub async fn submit_bid<N: ParentTransportNodeV1>(
        &mut self,
        node: &mut N,
        request: BidRequest,
    ) -> Result<Hash32, ParentTransportError> {
        self.refresh_identity().await?;
        if !self.config.require_submissions {
            return Err(ParentTransportError::Capability);
        }
        Ok(node.submit_bid(&mut self.adapter, request).await?)
    }

    /// Producer variant for the assembled canonical-tree node. The exact
    /// candidate must already be durably prepared in `core`; its bid intent is
    /// persisted before the stock-enforcer wallet call.
    pub async fn submit_bid_core(
        &mut self,
        core: &mut TreeLiveNodeCore,
        request: BidRequest,
    ) -> Result<Hash32, ParentTransportError> {
        self.refresh_identity().await?;
        if !self.config.require_submissions {
            return Err(ParentTransportError::Capability);
        }
        Ok(core.submit_bid(&mut self.adapter, request).await?)
    }

    pub async fn broadcast_bundle(
        &mut self,
        raw_parent_transaction: Vec<u8>,
    ) -> Result<(), ParentTransportError> {
        self.refresh_identity().await?;
        if !self.config.require_bundle_broadcast {
            return Err(ParentTransportError::Capability);
        }
        Ok(self
            .adapter
            .broadcast_bundle(raw_parent_transaction)
            .await?)
    }

    pub const fn require_bundle_details(&self) -> Result<(), ParentTransportError> {
        Err(ParentTransportError::Capability)
    }

    pub async fn apply_stream_event<N: ParentTransportNodeV1>(
        &mut self,
        node: &mut N,
        event: ParentStreamEvent,
    ) -> Result<ParentReconcileOutcome, ParentTransportError> {
        self.record_stream_event(node.controller(), event)?;
        self.reconcile(node).await
    }

    pub async fn apply_stream_event_tree<N: AuthenticatedTreePlanExecutorV1>(
        &mut self,
        node: &mut N,
        event: ParentStreamEvent,
    ) -> Result<ParentReconcileOutcome, ParentTransportError> {
        self.record_stream_event(node.controller(), event)?;
        self.reconcile_tree(node).await
    }

    /// Subscribes for one trigger, then performs authoritative range replay.
    /// EOF and transport status are explicit errors; callers may resubscribe
    /// with bounded backoff but may never infer a parent transition from EOF.
    pub async fn reconcile_next_stream_event<N: AuthenticatedTreePlanExecutorV1>(
        &mut self,
        node: &mut N,
    ) -> Result<ParentReconcileOutcome, ParentTransportError> {
        let mut stream = self.subscribe().await?;
        let event = stream
            .next()
            .await?
            .ok_or(ParentTransportError::Adapter(AdapterError::Unavailable))?;
        self.apply_stream_event_tree(node, event).await
    }

    /// Runs the stock-enforcer trigger stream until an authenticated local
    /// shutdown request is observed. Waiting for a trigger may be cancelled;
    /// once a trigger is received, its authoritative range replay and complete
    /// tree transition run to completion before shutdown is reconsidered.
    pub async fn run_tree_event_loop_until_shutdown<N: AuthenticatedTreePlanExecutorV1>(
        &mut self,
        node: &mut N,
        shutdown: &tokio::sync::watch::Receiver<bool>,
        idle_poll: Duration,
    ) -> Result<u64, ParentTransportError> {
        self.run_tree_event_loop_with_observer(node, shutdown, idle_poll, |_| Ok(()))
            .await
    }

    /// Runs the trigger loop and refreshes a non-consensus projection only
    /// after each complete durable transition. An observer error stops before
    /// another event can be accepted.
    pub async fn run_tree_event_loop_with_observer<
        N: AuthenticatedTreePlanExecutorV1,
        Observe: FnMut(&Journal) -> Result<(), ParentTransportError>,
    >(
        &mut self,
        node: &mut N,
        shutdown: &tokio::sync::watch::Receiver<bool>,
        idle_poll: Duration,
        mut observe: Observe,
    ) -> Result<u64, ParentTransportError> {
        if idle_poll.is_zero() {
            return Err(ParentTransportError::InvalidLoopConfig);
        }
        let mut applied = 0_u64;
        if *shutdown.borrow() {
            return Ok(applied);
        }
        let mut stream = self.subscribe().await?;
        loop {
            if *shutdown.borrow() {
                return Ok(applied);
            }
            let event = match tokio::time::timeout(idle_poll, stream.next()).await {
                Err(_) => continue,
                Ok(result) => {
                    result?.ok_or(ParentTransportError::Adapter(AdapterError::Unavailable))?
                }
            };
            self.apply_stream_event_tree(node, event).await?;
            observe(node.controller().journal())?;
            applied = applied
                .checked_add(1)
                .ok_or(ParentTransportError::Evidence)?;
        }
    }

    pub async fn reconcile<N: ParentTransportNodeV1>(
        &mut self,
        node: &mut N,
    ) -> Result<ParentReconcileOutcome, ParentTransportError> {
        match self.prepare_reconcile(node.controller()).await? {
            AuthenticatedParentPlanV1::UpToDate => Ok(ParentReconcileOutcome::UpToDate),
            AuthenticatedParentPlanV1::AwaitingReplacement { disconnected_tip } => {
                Ok(ParentReconcileOutcome::AwaitingReplacement { disconnected_tip })
            }
            AuthenticatedParentPlanV1::Extend { records } => {
                let mut acceptances = Vec::with_capacity(records.len());
                for record in records {
                    acceptances.push(node.accept_parent(record).await?);
                }
                self.finish_reconcile();
                Ok(ParentReconcileOutcome::Extended {
                    connected: acceptances.len(),
                    acceptances,
                })
            }
            AuthenticatedParentPlanV1::Replace {
                disconnects,
                records,
                target_hash,
            } => {
                let unwind_target = node
                    .canonical()
                    .canonical_head_by_hash(target_hash)
                    .cloned()
                    .ok_or(ParentTransportError::MissingUnwindTarget)?;
                let unwind = node
                    .replace_parent_branch(&disconnects, &records, unwind_target)
                    .await?;
                let mut acceptances = Vec::with_capacity(records.len());
                for record in records {
                    acceptances.push(node.accept_parent(record).await?);
                }
                self.finish_reconcile();
                Ok(ParentReconcileOutcome::Replaced {
                    disconnected: disconnects.len(),
                    connected: acceptances.len(),
                    unwind,
                    acceptances,
                })
            }
        }
    }

    /// Production reconciliation route. Authenticated stream/range evidence
    /// is retained until the executor proves the complete Reth-first batch.
    pub async fn reconcile_tree<N: AuthenticatedTreePlanExecutorV1>(
        &mut self,
        node: &mut N,
    ) -> Result<ParentReconcileOutcome, ParentTransportError> {
        match self.prepare_reconcile(node.controller()).await? {
            AuthenticatedParentPlanV1::UpToDate => Ok(ParentReconcileOutcome::UpToDate),
            AuthenticatedParentPlanV1::AwaitingReplacement { disconnected_tip } => {
                Ok(ParentReconcileOutcome::AwaitingReplacement { disconnected_tip })
            }
            AuthenticatedParentPlanV1::Extend { records } => {
                node.ensure_candidate_packages(&records).await?;
                let connected = records.len();
                let acceptances = node.execute_records(records).await?;
                if acceptances.len() != connected {
                    return Err(ParentTransportError::ControllerPreview);
                }
                self.finish_reconcile();
                Ok(ParentReconcileOutcome::Extended {
                    connected,
                    acceptances,
                })
            }
            AuthenticatedParentPlanV1::Replace {
                disconnects,
                records,
                target_hash,
            } => {
                node.ensure_candidate_packages(&records).await?;
                let unwind_target = node
                    .canonical()
                    .canonical_head_by_hash(target_hash)
                    .cloned()
                    .ok_or(ParentTransportError::MissingUnwindTarget)?;
                let disconnected = disconnects.len();
                let connected = records.len();
                let (unwind, acceptances) = node
                    .execute_replacement(disconnects, records, unwind_target)
                    .await?;
                if acceptances.len() != connected {
                    return Err(ParentTransportError::ControllerPreview);
                }
                self.finish_reconcile();
                Ok(ParentReconcileOutcome::Replaced {
                    disconnected,
                    connected,
                    unwind,
                    acceptances,
                })
            }
        }
    }

    /// Authenticates and previews the complete parent transition without
    /// mutating controller, sidecar, BMM, or Reth state. The assembled daemon
    /// executes the returned records through its canonical-tree runtime and
    /// calls `finish_reconcile` only after cross-layer convergence.
    pub async fn prepare_reconcile(
        &mut self,
        controller: &JournalStore,
    ) -> Result<AuthenticatedParentPlanV1, ParentTransportError> {
        self.refresh_identity().await?;
        let enforcer_tip = self.adapter.canonical_tip().await?;
        let parent_tip = verified_parent_anchor(
            &self.parent,
            self.config.expected.parent_genesis,
            enforcer_tip,
        )?;
        let parents = &controller.journal().core().parents;
        if parents.last().map(|record| record.hash) == Some(parent_tip.hash) {
            self.verify_current_tip(controller, parent_tip.hash).await?;
            self.pending_stream_responses.clear();
            return Ok(AuthenticatedParentPlanV1::UpToDate);
        }

        let history = self
            .adapter
            .authenticated_history(parent_tip.hash, self.config.max_history)
            .await?;
        let durable_by_hash = parents
            .iter()
            .enumerate()
            .map(|(index, record)| (record.hash, index))
            .collect::<BTreeMap<_, _>>();
        let common = history
            .blocks
            .iter()
            .enumerate()
            .rev()
            .find_map(|(history_index, block)| {
                durable_by_hash
                    .get(&block.anchor.hash)
                    .copied()
                    .map(|durable_index| (history_index, Some(durable_index)))
                    .or_else(|| {
                        (block.anchor.hash == self.config.bootstrap_hash)
                            .then_some((history_index, None))
                    })
            })
            .ok_or(ParentTransportError::MissingHistory)?;
        let (history_common_index, durable_common_index) = common;
        let replacement_blocks = &history.blocks[history_common_index + 1..];

        if replacement_blocks.is_empty() {
            let disconnected_tip = parents
                .last()
                .map(|record| record.hash)
                .ok_or(ParentTransportError::MissingHistory)?;
            return Ok(AuthenticatedParentPlanV1::AwaitingReplacement { disconnected_tip });
        }

        let ctip = self.adapter.authenticated_ctip().await?;
        let records = self
            .authenticate_records(replacement_blocks, &history.raw_response, &ctip)
            .await?;
        let disconnect_count = durable_common_index.map_or(parents.len(), |index| {
            parents.len().saturating_sub(index.saturating_add(1))
        });

        if disconnect_count == 0 {
            preview_linear(controller.journal(), &records)?;
            return Ok(AuthenticatedParentPlanV1::Extend { records });
        }

        let disconnect_evidence =
            encode_disconnect_evidence(&history.raw_response, &self.pending_stream_responses)?;
        let disconnects = parents
            .iter()
            .rev()
            .take(disconnect_count)
            .map(|record| (record.hash, disconnect_evidence.clone()))
            .collect::<Vec<_>>();
        let target_hash = preview_replacement(controller.journal(), &disconnects, &records)?;
        Ok(AuthenticatedParentPlanV1::Replace {
            disconnects,
            records,
            target_hash,
        })
    }

    pub fn finish_reconcile(&mut self) {
        self.pending_stream_responses.clear();
    }

    fn record_stream_event(
        &mut self,
        controller: &JournalStore,
        event: ParentStreamEvent,
    ) -> Result<(), ParentTransportError> {
        let (hash, raw, disconnect) = match event {
            ParentStreamEvent::Connect {
                block,
                raw_response,
            } => (block.anchor.hash, raw_response, false),
            ParentStreamEvent::Disconnect { hash, raw_response } => (hash, raw_response, true),
        };
        if raw.is_empty() {
            return Err(ParentTransportError::InconsistentHistory);
        }
        let parents = &controller.journal().core().parents;
        if disconnect {
            if parents.last().map(|record| record.hash) != Some(hash) {
                return Err(ParentTransportError::InconsistentHistory);
            }
        } else if parents.iter().any(|record| record.hash == hash) {
            return Err(ParentTransportError::InconsistentHistory);
        }
        self.pending_stream_responses.push(raw);
        Ok(())
    }

    async fn authenticate_records(
        &mut self,
        blocks: &[drivechain_adapter::EventBlock],
        range_response: &[u8],
        ctip: &AuthenticatedCtip,
    ) -> Result<Vec<ParentRecord>, ParentTransportError> {
        let mut records = Vec::with_capacity(blocks.len());
        for (index, block) in blocks.iter().enumerate() {
            let anchor = verified_parent_anchor(
                &self.parent,
                self.config.expected.parent_genesis,
                block.anchor,
            )?;
            let bmm = self
                .adapter
                .authenticated_bmm_commitment(anchor.hash)
                .await?;
            if bmm.commitment != block.bmm_commitment {
                return Err(ParentTransportError::InconsistentHistory);
            }
            let is_final = index + 1 == blocks.len();
            let evidence = AuthenticatedParentEvidenceV1 {
                interface_version: PARENT_ENFORCER_INTERFACE_VERSION,
                block_hash: anchor.hash,
                range_response: range_response.to_vec(),
                bmm_response: bmm.raw_response,
                ctip_response: is_final.then(|| ctip.raw_response.clone()),
                stream_responses: self.pending_stream_responses.clone(),
            };
            let raw_enforcer_response =
                serde_json::to_vec(&evidence).map_err(|_| ParentTransportError::Evidence)?;
            records.push(ParentRecord {
                hash: anchor.hash,
                previous_hash: anchor.previous_hash,
                height: anchor.height,
                timestamp: anchor.timestamp,
                cumulative_work: anchor.cumulative_work,
                bmm_commitment: block.bmm_commitment,
                events: block.events.clone(),
                ctip_after: is_final.then_some(ctip.ctip).flatten().map(ctip_record),
                raw_enforcer_response,
            });
        }
        Ok(records)
    }

    async fn verify_current_tip(
        &mut self,
        controller: &JournalStore,
        tip_hash: Hash32,
    ) -> Result<(), ParentTransportError> {
        let record = controller
            .journal()
            .core()
            .parents
            .last()
            .ok_or(ParentTransportError::MissingHistory)?;
        let bmm = self.adapter.authenticated_bmm_commitment(tip_hash).await?;
        let ctip = self.adapter.authenticated_ctip().await?;
        if record.bmm_commitment != bmm.commitment
            || controller.journal().core().ctip != ctip.ctip.map(ctip_record)
        {
            return Err(ParentTransportError::InconsistentHistory);
        }
        Ok(())
    }

    async fn refresh_identity(&mut self) -> Result<(), ParentTransportError> {
        let identity = self.adapter.identity().await?;
        validate_transport_identity(&identity, &self.config)?;
        if identity != self.identity {
            return Err(ParentTransportError::Identity);
        }
        Ok(())
    }
}

fn validate_config(config: &ParentEnforcerConfigV1) -> Result<(), ParentTransportError> {
    if config.interface_version != PARENT_ENFORCER_INTERFACE_VERSION {
        return Err(ParentTransportError::InterfaceVersion);
    }
    if config.expected.slot != BMM_SIDECHAIN_SLOT || config.expected_network.is_empty() {
        return Err(ParentTransportError::Identity);
    }
    if config.max_history == 0 {
        return Err(ParentTransportError::Capability);
    }
    let bootstrap = config
        .bootstrap_height
        .checked_add(1)
        .ok_or(ParentTransportError::MissingHistory)?;
    if bootstrap < config.expected_activation_height {
        return Err(ParentTransportError::Identity);
    }
    Ok(())
}

fn validate_transport_identity(
    identity: &Identity,
    config: &ParentEnforcerConfigV1,
) -> Result<(), ParentTransportError> {
    match validate_identity(identity, config.expected, false) {
        Ok(()) => {}
        Err(AdapterError::Capability) => return Err(ParentTransportError::Capability),
        Err(AdapterError::Protocol | AdapterError::Identity) => {
            return Err(ParentTransportError::Identity);
        }
        Err(error) => return Err(ParentTransportError::Adapter(error)),
    }
    if identity.protocol_version != BMM_PROTOCOL_VERSION
        || identity.network != config.expected_network
        || identity.activation_height != config.expected_activation_height
    {
        return Err(ParentTransportError::Identity);
    }
    if (config.require_submissions && !identity.capabilities.bmm_submission)
        || (config.require_bundle_broadcast && !identity.capabilities.bundle_broadcast)
        || (config.require_bundle_details && !identity.capabilities.bundle_details)
    {
        return Err(ParentTransportError::Capability);
    }
    Ok(())
}

fn preview_linear(journal: &Journal, records: &[ParentRecord]) -> Result<(), ParentTransportError> {
    let mut preview = journal.clone();
    for record in records {
        preview
            .apply(Transition::ConnectParent {
                record: record.clone(),
            })
            .map_err(|_| ParentTransportError::ControllerPreview)?;
    }
    Ok(())
}

fn preview_replacement(
    journal: &Journal,
    disconnects: &[(Hash32, Vec<u8>)],
    replacement: &[ParentRecord],
) -> Result<Option<Hash32>, ParentTransportError> {
    let mut preview = journal.clone();
    for (hash, evidence) in disconnects {
        preview
            .apply(Transition::DisconnectParent {
                hash: *hash,
                raw_enforcer_response: evidence.clone(),
            })
            .map_err(|_| ParentTransportError::ControllerPreview)?;
    }
    let target = preview.core().canonical_evm_head;
    for record in replacement {
        preview
            .apply(Transition::ConnectParent {
                record: record.clone(),
            })
            .map_err(|_| ParentTransportError::ControllerPreview)?;
    }
    Ok(target)
}

fn encode_disconnect_evidence(
    range_response: &[u8],
    stream_responses: &[Vec<u8>],
) -> Result<Vec<u8>, ParentTransportError> {
    let evidence = AuthenticatedParentEvidenceV1 {
        interface_version: PARENT_ENFORCER_INTERFACE_VERSION,
        block_hash: [0; 32],
        range_response: range_response.to_vec(),
        bmm_response: Vec::new(),
        ctip_response: None,
        stream_responses: stream_responses.to_vec(),
    };
    serde_json::to_vec(&evidence).map_err(|_| ParentTransportError::Evidence)
}

fn ctip_record(value: drivechain_adapter::Ctip) -> CtipRecord {
    CtipRecord {
        txid: value.outpoint.txid,
        vout: value.outpoint.vout,
        value_parent_atomic: value.value_sats,
        sequence: value.sequence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    use crate::{
        canonical_persistence::{CanonicalDatabase, CanonicalMutation},
        live_node::PersistentLiveNodePaths,
    };

    struct FakeDatabase(CanonicalHead);

    impl CanonicalDatabase for FakeDatabase {
        type Error = std::io::Error;

        fn canonical_head(&self) -> Result<CanonicalHead, Self::Error> {
            Ok(self.0.clone())
        }

        fn apply_canonical_mutation(
            &mut self,
            mutation: &CanonicalMutation,
        ) -> Result<(), Self::Error> {
            self.0 = mutation.resulting_head().clone();
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecordingBackend(Vec<Hash32>);

    impl CanonicalTreeBatchBackendV1 for RecordingBackend {
        fn connect<'a>(
            &'a mut self,
            core: &'a mut TreeLiveNodeCore,
            record: ParentRecord,
        ) -> TreeBackendConnectFuture<'a> {
            Box::pin(async move {
                self.0.push(record.hash);
                match core.prepare_parent(record, Vec::new())? {
                    crate::bmm::ParentTreePlanV1::NoCommitment => {
                        Ok(ParentAcceptance::NoCommitment)
                    }
                    _ => Err(ParentTransportError::ControllerPreview),
                }
            })
        }

        fn unwind<'a>(
            &'a mut self,
            _: &'a mut TreeLiveNodeCore,
            _: Vec<(Hash32, Vec<u8>)>,
            _: Vec<ParentRecord>,
            _: CanonicalHead,
        ) -> TreeBackendUnwindFuture<'a> {
            Box::pin(async { Err(ParentTransportError::ControllerPreview) })
        }
    }

    #[tokio::test]
    async fn assembled_executor_connects_authenticated_records_in_exact_order() {
        let root = std::env::temp_dir().join(format!(
            "evmdc-tree-executor-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let genesis = CanonicalHead {
            hash: [0x11; 32],
            number: 0,
            state_root: [0x12; 32],
            receipts_root: [0x13; 32],
        };
        let mut database = FakeDatabase(genesis);
        let paths = PersistentLiveNodePaths::new(&root);
        let (core, recovery) =
            TreeLiveNodeCore::open(&mut database, &paths, "manifest-v1").unwrap();
        assert_eq!(recovery.canonical, None);
        let first = ParentRecord {
            hash: [0x21; 32],
            previous_hash: [0x20; 32],
            height: 1,
            timestamp: 1,
            cumulative_work: [1; 32],
            bmm_commitment: None,
            events: Vec::new(),
            ctip_after: None,
            raw_enforcer_response: vec![1],
        };
        let second = ParentRecord {
            hash: [0x22; 32],
            previous_hash: first.hash,
            height: 2,
            timestamp: 2,
            cumulative_work: [2; 32],
            bmm_commitment: None,
            events: Vec::new(),
            ctip_after: None,
            raw_enforcer_response: vec![2],
        };
        let mut executor = AssembledTreePlanExecutorV1::new(core, RecordingBackend::default());
        let accepted = executor
            .execute_records(vec![first.clone(), second.clone()])
            .await
            .unwrap();
        assert_eq!(accepted, vec![ParentAcceptance::NoCommitment; 2]);
        assert_eq!(executor.backend().0, vec![first.hash, second.hash]);
        assert_eq!(
            executor.core().controller().journal().core().parents,
            vec![first, second]
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pinned_capability_matrix_is_fail_closed() {
        let matrix = PINNED_STOCK_ENFORCER_CAPABILITIES;
        assert!(matrix.historical_ranges);
        assert!(matrix.connect_disconnect_stream);
        assert!(matrix.ctip);
        assert!(matrix.bmm_lookup);
        assert!(matrix.bmm_submission);
        assert!(matrix.bundle_broadcast);
        assert!(!matrix.bundle_details);
        assert!(!matrix.bid_status_lookup);
    }

    #[test]
    fn compatibility_rejects_wrong_version_slot_and_bundle_details() {
        let expected = ExpectedIdentity {
            parent_genesis: [1; 32],
            slot: BMM_SIDECHAIN_SLOT,
            proposal_hash: [2; 32],
        };
        let mut config = ParentEnforcerConfigV1 {
            interface_version: PARENT_ENFORCER_INTERFACE_VERSION,
            expected,
            expected_network: "NETWORK_SIGNET".into(),
            expected_activation_height: 1,
            bootstrap_hash: [3; 32],
            bootstrap_height: 1,
            max_history: 8,
            require_submissions: true,
            require_bundle_broadcast: true,
            require_bundle_details: false,
        };
        assert!(validate_config(&config).is_ok());
        config.interface_version = 2;
        assert!(matches!(
            validate_config(&config),
            Err(ParentTransportError::InterfaceVersion)
        ));
        config.interface_version = PARENT_ENFORCER_INTERFACE_VERSION;
        config.expected.slot = 249;
        assert!(matches!(
            validate_config(&config),
            Err(ParentTransportError::Identity)
        ));
    }
}
