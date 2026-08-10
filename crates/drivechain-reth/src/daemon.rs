//! Fail-closed assembly gates for the pinned-Reth daemon.
//!
//! The assembled import boundary is the project-owned payload service plus
//! canonical-tree coordinator. The older direct `ProviderFactory` importer is
//! not an assembled-node option. Launch remains fail-closed because pinned
//! Reth 2.2 unwinds its canonical overlay without emitting the notification
//! required to keep RPC filters and the transaction pool synchronized.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    marker::PhantomData,
    net::{IpAddr, SocketAddr},
    path::{Component, Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use alloy_consensus::{Transaction as _, TxType};
use alloy_eips::eip2718::Decodable2718;
use alloy_genesis::Genesis;
use alloy_primitives::Address;
use drivechain_adapter::{
    Ctip, ExpectedIdentity, ParentAnchor,
    parent_rpc::{BitcoinParentRpc, HttpJsonRpc},
};
use drivechain_controller::{
    journal::{Journal, JournalStore, Transition},
    m6::transaction_id,
    monetary::RequestState,
};
use drivechain_engine::{
    SYSTEM_ADDRESS, WITHDRAWAL_SYSTEM_CONTRACT,
    block_environment::{
        BLOCK_ENVIRONMENT_VERSION, BlockEnvironmentConfigV1, BlockEnvironmentProductionGatesV1,
        ForkIdentifierV1, TransactionTypeV1, TransactionValidationInputV1,
        validate_transaction_policy,
    },
};
use drivechain_rpc::{
    BundleStatus, CandidatePackageStatus, DepositStatus, DrivechainReadApi, DrivechainReadError,
    FinalityStatus, WithdrawalStatus,
};
use drivechain_types::{
    BundleOutcome, Cursor, Deposit, Hash32, OutPoint, ParentEventTag, SupplySnapshot,
    SystemOperation,
};
use jsonrpsee::{core::client::ClientT, http_client::HttpClientBuilder, rpc_params};
use metrics::{counter, gauge};
use reth_chain_state::{CanonStateSubscriptions, PersistedBlockSubscriptions};
use reth_ethereum::{TransactionSigned, chainspec::ChainSpec, primitives::SignedTransaction as _};
use reth_node_api::{FullNodeTypes, NodeTypes, NodeTypesWithDBAdapter};
use reth_node_builder::{
    Node, NodeAdapter, NodeBuilder, NodeConfig, components::ComponentsBuilder,
};
use reth_node_core::{
    args::{DatadirArgs, RpcServerArgs},
    dirs::{DataDirPath, MaybePlatformPath},
};
use reth_node_ethereum::{
    EthereumAddOns, EthereumConsensusBuilder, EthereumEngineValidatorBuilder,
    EthereumEthApiBuilder, EthereumExecutorBuilder, EthereumNetworkBuilder, EthereumNode,
    EthereumPoolBuilder,
};
use reth_provider::{BlockHashReader, BlockNumReader, HeaderProvider, providers::RocksDBBuilder};
use reth_rpc_server_types::{RethRpcModule, RpcModuleSelection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    EVM_CHAIN_ID, SIDECHAIN_SLOT,
    bmm::{
        BMM_EXECUTION_WITNESS_VERSION, BMM_FINALIZED_PARENT_DEPTH, BMM_METADATA_VERSION,
        BMM_PROTOCOL_VERSION, BMM_SAFE_PARENT_DEPTH, BidRequest, PersistedCandidate,
    },
    candidate_builder::{build_candidate, execution_plan_since, freeze_best_transactions},
    canonical_persistence::CanonicalHead,
    live_node::{PersistentLiveNodePaths, TreeLiveNodeCore},
    parent_transport::{
        AssembledTreePlanExecutorV1, AuthenticatedTreePlanExecutorV1,
        PARENT_ENFORCER_INTERFACE_VERSION, PINNED_STOCK_ENFORCER_CAPABILITIES,
        ParentEnforcerCapabilitiesV1, ParentEnforcerConfigV1, ParentReconcileOutcome,
        ParentTransportError, RethCanonicalTreeBackendConfigV1, RethCanonicalTreeBackendV1,
        StockEnforcerTransportV1, TreeCandidateFuture, TreePlanFuture, TreeReplacementFuture,
    },
    payload_service::{
        DrivechainEngineTypes, DrivechainPayloadServiceBuilder, RethCanonicalTreePortV1,
        drivechain_payload_service,
    },
    reth_canonical_database::RethDurableCanonicalView,
    reth_rehydrator::EthereumExecutedBlockRehydrator,
};

pub const ASSEMBLED_NODE_CONFIG_VERSION: u16 = 3;
pub const PRODUCTION_AUTHORIZED: bool = false;
pub const MAX_CANDIDATE_PACKAGE_RPC_BYTES: usize = 64 * 1024 * 1024;
pub const WITHDRAWAL_PORTAL_RUNTIME_SHA256: [u8; 32] = [
    0x0f, 0xe6, 0x50, 0xa6, 0x23, 0xc7, 0x6f, 0x0b, 0xed, 0xe8, 0x2e, 0x8b, 0x91, 0x71, 0x79, 0x63,
    0x30, 0x09, 0xac, 0x8d, 0x01, 0x1e, 0x1d, 0x8c, 0x25, 0x5d, 0xc1, 0x7f, 0x30, 0xa5, 0x44, 0x8e,
];
pub const LOCAL_DEV_MANIFEST_ID: &str =
    "evmdc-local-dev-slot6-chain1337-protocol1-sidecar2-metadata3-witness2";
pub const LOCAL_DEV_PARENT_GENESIS: Hash32 = [
    0x00, 0x00, 0x00, 0x08, 0x81, 0x98, 0x73, 0xe9, 0x25, 0x42, 0x2c, 0x1f, 0xf0, 0xf9, 0x9f, 0x7c,
    0xc9, 0xbb, 0xb2, 0x32, 0xaf, 0x63, 0xa0, 0x77, 0xa4, 0x80, 0xa3, 0x63, 0x3b, 0xee, 0x1e, 0xf6,
];
/// Bitcoin Core regtest genesis (`getblockhash 0` on a stock regtest chain).
pub const REGTEST_PARENT_GENESIS: Hash32 = [
    0x0f, 0x91, 0x88, 0xf1, 0x3c, 0xb7, 0xb2, 0xc7, 0x1f, 0x2a, 0x33, 0x5e, 0x3a, 0x4f, 0xc3, 0x28,
    0xbf, 0x5b, 0xeb, 0x43, 0x60, 0x12, 0xaf, 0xca, 0x59, 0x0b, 0x1a, 0x11, 0x46, 0x6e, 0x22, 0x06,
];
pub const LOCAL_DEV_PROPOSAL: Hash32 = [
    0x21, 0x16, 0x95, 0x9a, 0xbb, 0xd4, 0x7c, 0xb7, 0x63, 0x0e, 0x00, 0xa2, 0x3a, 0xb0, 0x64, 0xa3,
    0x73, 0xef, 0x0e, 0xa3, 0x94, 0x6c, 0x0d, 0x09, 0x79, 0x70, 0xb7, 0x5d, 0x12, 0x7f, 0x94, 0x79,
];

/// Allowed (parent_network, enforcer_network, parent_genesis) triples for
/// private verification. Production remains hard-blocked separately.
fn allowed_parent_identity(
    parent_network: &str,
    enforcer_network: &str,
    parent_genesis: Hash32,
    sidechain_proposal: Hash32,
) -> bool {
    if sidechain_proposal != LOCAL_DEV_PROPOSAL {
        return false;
    }
    // Existing local-dev path (signet-shaped genesis used by unit fixtures).
    if parent_network == "local-dev"
        && enforcer_network == "NETWORK_SIGNET"
        && parent_genesis == LOCAL_DEV_PARENT_GENESIS
    {
        return true;
    }
    // Isolated regtest stack: compose.drivechain-local-regtest.yml + activated slot 6.
    if parent_network == "local-regtest"
        && enforcer_network == "NETWORK_REGTEST"
        && parent_genesis == REGTEST_PARENT_GENESIS
    {
        return true;
    }
    false
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DaemonModeV1 {
    IsolatedValidation,
    Production,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DaemonVolumesV1 {
    pub root: PathBuf,
    pub reth_data: PathBuf,
    pub controller: PathBuf,
    pub canonical: PathBuf,
    pub bmm: PathBuf,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DaemonRpcV1 {
    pub http: SocketAddr,
    pub ws: SocketAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentRpcCredentialsV1 {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrivateProducerConfigV1 {
    pub beneficiary: [u8; 20],
    pub bid_parent_atomic: u64,
    pub maximum_transactions: usize,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RequiredParentCapabilitiesV1 {
    pub historical_ranges: bool,
    pub connect_disconnect_stream: bool,
    pub ctip: bool,
    pub bmm_lookup: bool,
    pub bmm_submission: bool,
    pub bundle_broadcast: bool,
    pub bundle_details: bool,
    pub bid_status_lookup: bool,
}

impl RequiredParentCapabilitiesV1 {
    pub const fn supported(self, actual: ParentEnforcerCapabilitiesV1) -> bool {
        (!self.historical_ranges || actual.historical_ranges)
            && (!self.connect_disconnect_stream || actual.connect_disconnect_stream)
            && (!self.ctip || actual.ctip)
            && (!self.bmm_lookup || actual.bmm_lookup)
            && (!self.bmm_submission || actual.bmm_submission)
            && (!self.bundle_broadcast || actual.bundle_broadcast)
            && (!self.bundle_details || actual.bundle_details)
            && (!self.bid_status_lookup || actual.bid_status_lookup)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AssembledNodeConfigV1 {
    pub version: u16,
    pub mode: DaemonModeV1,
    pub production_authorized: bool,
    pub chain_id: u64,
    pub sidechain_slot: u8,
    pub protocol_version: u16,
    pub metadata_version: u16,
    pub execution_witness_version: u16,
    pub parent_interface_version: u16,
    pub safe_parent_depth: u32,
    pub finalized_parent_depth: u32,
    pub parent_network: String,
    pub enforcer_network: String,
    pub parent_genesis: Hash32,
    pub sidechain_proposal: Hash32,
    pub activation_height: u32,
    pub bootstrap_height: u32,
    pub bootstrap_hash: Hash32,
    pub max_parent_history: u32,
    pub genesis_path: PathBuf,
    pub parent_rpc_endpoint: String,
    pub enforcer_endpoint: String,
    #[serde(default)]
    pub candidate_rpc_endpoints: Vec<String>,
    pub volumes: DaemonVolumesV1,
    pub rpc: DaemonRpcV1,
    /// Loopback-only Prometheus endpoint. It is deliberately distinct from
    /// public Ethereum RPC so monitoring never expands the RPC trust boundary.
    pub metrics: SocketAddr,
    pub required_parent_capabilities: RequiredParentCapabilitiesV1,
    #[serde(default)]
    pub private_producer: Option<PrivateProducerConfigV1>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedDaemonConfigV1 {
    config: AssembledNodeConfigV1,
    canonical_root: PathBuf,
}

impl CheckedDaemonConfigV1 {
    pub const fn config(&self) -> &AssembledNodeConfigV1 {
        &self.config
    }

    pub fn canonical_root(&self) -> &Path {
        &self.canonical_root
    }

    pub fn tree_assembly(&self) -> TreeCoordinatorAssemblyV1 {
        TreeCoordinatorAssemblyV1 {
            crash_marker: self
                .config
                .volumes
                .canonical
                .with_extension("tree-crash-v1.json"),
            ingress: AssembledImportIngressV1::ProjectPayloadService,
            direct_database_import: false,
            synthetic_notifications: false,
            pinned_reth_unwind_notification_repair: true,
            private_overlay_access: false,
            production_authorized: PRODUCTION_AUTHORIZED,
        }
    }

    pub fn parent_transport_config(&self) -> ParentEnforcerConfigV1 {
        ParentEnforcerConfigV1 {
            interface_version: PARENT_ENFORCER_INTERFACE_VERSION,
            expected: ExpectedIdentity {
                parent_genesis: self.config.parent_genesis,
                slot: self.config.sidechain_slot,
                proposal_hash: self.config.sidechain_proposal,
            },
            expected_network: self.config.enforcer_network.clone(),
            expected_activation_height: self.config.activation_height,
            bootstrap_hash: self.config.bootstrap_hash,
            bootstrap_height: self.config.bootstrap_height,
            max_history: self.config.max_parent_history,
            require_submissions: self.config.required_parent_capabilities.bmm_submission,
            require_bundle_broadcast: self.config.required_parent_capabilities.bundle_broadcast,
            require_bundle_details: self.config.required_parent_capabilities.bundle_details,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssembledImportIngressV1 {
    ProjectPayloadService,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeCoordinatorAssemblyV1 {
    pub crash_marker: PathBuf,
    pub ingress: AssembledImportIngressV1,
    pub direct_database_import: bool,
    pub synthetic_notifications: bool,
    pub pinned_reth_unwind_notification_repair: bool,
    pub private_overlay_access: bool,
    pub production_authorized: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcCompatibilityV1 {
    pub standard_modules: &'static [RethRpcModule],
    pub drivechain_read_only: &'static [&'static str],
    pub system_operations_public: bool,
    pub canonicalization_public: bool,
    pub bid_controls_public: bool,
    pub operator_mutations_public: bool,
}

pub const RPC_COMPATIBILITY_V1: RpcCompatibilityV1 = RpcCompatibilityV1 {
    standard_modules: &[
        RethRpcModule::Eth,
        RethRpcModule::Net,
        RethRpcModule::Web3,
        RethRpcModule::Txpool,
        RethRpcModule::Debug,
        RethRpcModule::Trace,
    ],
    drivechain_read_only: &drivechain_rpc::PUBLIC_METHODS,
    system_operations_public: false,
    canonicalization_public: false,
    bid_controls_public: false,
    operator_mutations_public: false,
};

/// Immutable-at-read-time RPC projection refreshed only after a complete
/// canonical controller transition. Poisoned synchronization state returns a
/// JSON-RPC server error instead of stale or fabricated monetary data.
#[derive(Clone)]
pub struct JournalRpcViewV1 {
    journal: Arc<RwLock<Journal>>,
    candidates: Arc<RwLock<BTreeMap<Hash32, CandidatePackageStatus>>>,
}

impl JournalRpcViewV1 {
    pub fn new(journal: &Journal) -> Self {
        Self {
            journal: Arc::new(RwLock::new(journal.clone())),
            candidates: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn refresh_candidates(
        &self,
        bmm: &crate::bmm::BmmStore,
    ) -> Result<(), DrivechainReadError> {
        let mut candidates = BTreeMap::new();
        for candidate in bmm.candidates() {
            let package =
                serde_json::to_vec(candidate).map_err(|_| DrivechainReadError::Unavailable)?;
            candidates.insert(
                candidate.candidate.hash,
                CandidatePackageStatus {
                    candidate_hash: candidate.candidate.hash,
                    package_sha256: Sha256::digest(&package).into(),
                    package_json: String::from_utf8(package)
                        .map_err(|_| DrivechainReadError::Unavailable)?,
                },
            );
        }
        *self
            .candidates
            .write()
            .map_err(|_| DrivechainReadError::Unavailable)? = candidates;
        Ok(())
    }

    pub fn refresh(&self, journal: &Journal) -> Result<(), DrivechainReadError> {
        *self
            .journal
            .write()
            .map_err(|_| DrivechainReadError::Unavailable)? = journal.clone();
        Ok(())
    }

    fn read<T>(&self, read: impl FnOnce(&Journal) -> T) -> Result<T, DrivechainReadError> {
        self.journal
            .read()
            .map(|journal| read(&journal))
            .map_err(|_| DrivechainReadError::Unavailable)
    }
}

impl DrivechainReadApi for JournalRpcViewV1 {
    fn anchor(&self, evm_hash: Hash32) -> Result<Option<ParentAnchor>, DrivechainReadError> {
        self.read(|journal| {
            journal
                .core()
                .parents
                .iter()
                .find(|parent| parent.bmm_commitment == Some(evm_hash))
                .map(parent_anchor)
        })
    }

    fn deposit(&self, id: Hash32) -> Result<Option<DepositStatus>, DrivechainReadError> {
        self.read(|journal| {
            for parent in &journal.core().parents {
                for event in &parent.events {
                    if event.tag != ParentEventTag::Deposit {
                        continue;
                    }
                    let Ok(deposit) = Deposit::decode(&event.payload) else {
                        continue;
                    };
                    if deposit.id() != id {
                        continue;
                    }
                    let applied = journal.core().system_batches.iter().find_map(
                        |(candidate_key, batch)| {
                            batch
                                .operations
                                .iter()
                                .any(|operation| {
                                    matches!(operation, SystemOperation::CreditDeposit { deposit_id, .. } if *deposit_id == id)
                                })
                                .then(|| decode_key(candidate_key))
                                .flatten()
                        },
                    );
                    return Some(DepositStatus {
                        deposit_id: id,
                        parent_anchor: parent_anchor(parent),
                        applied_evm_block: applied,
                        canonical: applied.is_some_and(|hash| canonical_candidate(journal, hash)),
                    });
                }
            }
            None
        })
    }

    fn withdrawal(&self, id: Hash32) -> Result<Option<WithdrawalStatus>, DrivechainReadError> {
        self.read(|journal| {
            let request = journal.core().monetary.request(&id)?;
            let bundle_id = journal.core().monetary.bundle_id_for_request(id);
            let outcome = bundle_id
                .and_then(|bundle_id| journal.core().bundle_evidence.get(&hex::encode(bundle_id)))
                .and_then(|evidence| evidence.terminal.as_ref())
                .map(|terminal| terminal.outcome);
            Some(WithdrawalStatus {
                request_id: id,
                state: match request.state {
                    RequestState::Requested => "pending",
                    RequestState::Bundled { .. } => "bundled",
                    RequestState::Succeeded { .. } => "succeeded",
                    RequestState::Requeued => "requeued",
                }
                .into(),
                bundle_id,
                canonical_parent_outcome: outcome.map(|outcome| {
                    match outcome {
                        BundleOutcome::Succeeded => "succeeded",
                        BundleOutcome::Failed => "failed",
                        BundleOutcome::Expired => "expired",
                        BundleOutcome::Replaced => "replaced",
                    }
                    .into()
                }),
            })
        })
    }

    fn bundle(&self, id: Hash32) -> Result<Option<BundleStatus>, DrivechainReadError> {
        self.read(|journal| {
            let bundle = journal.core().monetary.bundle(&id)?;
            let evidence = journal.core().bundle_evidence.get(&hex::encode(id))?;
            let terminal = evidence.terminal.as_ref();
            let parent_anchor = evidence.submitted_at.and_then(|cursor| {
                journal
                    .core()
                    .parents
                    .iter()
                    .find(|parent| parent.hash == cursor.parent_hash)
                    .map(parent_anchor)
            });
            Some(BundleStatus {
                bundle_id: id,
                m6id: evidence.m6id,
                state: match (evidence.replaced_by, terminal.map(|value| value.outcome)) {
                    (Some(_), _) => "replaced",
                    (_, Some(BundleOutcome::Succeeded)) => "succeeded",
                    (_, Some(BundleOutcome::Failed)) => "failed",
                    (_, Some(BundleOutcome::Expired)) => "expired",
                    (_, Some(BundleOutcome::Replaced)) => "replaced",
                    (_, None) if evidence.submitted_at.is_some() => "submitted",
                    (_, None) if evidence.broadcast_acknowledged => "registered",
                    (_, None) if evidence.broadcast_attempted => "registration-ambiguous",
                    _ => "constructed",
                }
                .into(),
                broadcast_attempted: evidence.broadcast_attempted,
                broadcast_acknowledged: evidence.broadcast_acknowledged,
                parent_anchor,
                raw_transaction_authenticated: transaction_id(
                    &bundle.bundle.raw_parent_transaction,
                ) == evidence.m6id,
                submitted_at: evidence.submitted_at,
                replaced_by: evidence.replaced_by,
                terminal_outcome: terminal.map(|value| value.outcome),
                terminal_at: terminal.map(|value| value.cursor),
                successful_parent_transaction: terminal
                    .and_then(|value| value.successful_transaction.clone()),
                ctip_transition_authenticated: terminal.is_some_and(|value| {
                    value.outcome != BundleOutcome::Succeeded
                        || (value.ctip_after.vout == 0
                            && value.ctip_after.sequence
                                == value.ctip_before.sequence.saturating_add(1))
                }),
            })
        })
    }

    fn finality(&self, evm_hash: Hash32) -> Result<Option<FinalityStatus>, DrivechainReadError> {
        self.read(|journal| {
            let tip_height = journal.core().parents.last()?.height;
            let anchor = journal
                .core()
                .parents
                .iter()
                .find(|parent| parent.bmm_commitment == Some(evm_hash))?;
            Some(FinalityStatus::from_depth(
                tip_height.saturating_sub(anchor.height),
                BMM_SAFE_PARENT_DEPTH,
                BMM_FINALIZED_PARENT_DEPTH,
            ))
        })
    }

    fn ctip(&self) -> Result<Option<Ctip>, DrivechainReadError> {
        self.read(|journal| {
            journal.core().ctip.map(|ctip| Ctip {
                outpoint: OutPoint {
                    txid: ctip.txid,
                    vout: ctip.vout,
                },
                value_sats: ctip.value_parent_atomic,
                sequence: ctip.sequence,
            })
        })
    }

    fn supply(&self) -> Result<SupplySnapshot, DrivechainReadError> {
        self.read(Journal::supply)
    }

    fn candidate(
        &self,
        hash: Hash32,
    ) -> Result<Option<CandidatePackageStatus>, DrivechainReadError> {
        self.candidates
            .read()
            .map(|candidates| candidates.get(&hash).cloned())
            .map_err(|_| DrivechainReadError::Unavailable)
    }
}

fn parent_anchor(parent: &drivechain_controller::journal::ParentRecord) -> ParentAnchor {
    ParentAnchor {
        hash: parent.hash,
        previous_hash: parent.previous_hash,
        height: parent.height,
        timestamp: parent.timestamp,
        cumulative_work: parent.cumulative_work,
    }
}

fn decode_key(key: &str) -> Option<Hash32> {
    hex::decode(key).ok()?.try_into().ok()
}

fn canonical_candidate(journal: &Journal, candidate: Hash32) -> bool {
    let mut cursor = journal.core().canonical_evm_head;
    while let Some(hash) = cursor {
        if hash == candidate {
            return true;
        }
        cursor = journal
            .core()
            .candidates
            .get(&hex::encode(hash))
            .map(|record| record.parent_evm_hash)
            .filter(|parent| *parent != [0; 32]);
    }
    false
}

/// Reth node preset whose payload component accepts only project-authenticated
/// executed blocks. All other execution, pool, network, consensus, and RPC
/// components remain the pinned upstream Ethereum implementations.
#[derive(Clone, Debug)]
pub struct DrivechainNodeV1 {
    payload_service: DrivechainPayloadServiceBuilder,
}

impl DrivechainNodeV1 {
    pub const fn new(payload_service: DrivechainPayloadServiceBuilder) -> Self {
        Self { payload_service }
    }
}

impl NodeTypes for DrivechainNodeV1 {
    type Primitives = reth_ethereum::EthPrimitives;
    type ChainSpec = ChainSpec;
    type Storage = reth_ethereum::provider::EthStorage;
    type Payload = DrivechainEngineTypes;
}

impl<N> Node<N> for DrivechainNodeV1
where
    N: FullNodeTypes<Types = Self>,
{
    type ComponentsBuilder = ComponentsBuilder<
        N,
        EthereumPoolBuilder,
        DrivechainPayloadServiceBuilder,
        EthereumNetworkBuilder,
        EthereumExecutorBuilder,
        EthereumConsensusBuilder,
    >;
    type AddOns =
        EthereumAddOns<NodeAdapter<N>, EthereumEthApiBuilder, EthereumEngineValidatorBuilder>;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        ComponentsBuilder::default()
            .node_types::<N>()
            .pool(EthereumPoolBuilder::default())
            .executor(EthereumExecutorBuilder::default())
            .payload(self.payload_service.clone())
            .network(EthereumNetworkBuilder::default())
            .consensus(EthereumConsensusBuilder::default())
    }

    fn add_ons(&self) -> Self::AddOns {
        EthereumAddOns::default()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DaemonConfigError {
    #[error("assembled-node config version or frozen network constants are invalid")]
    FrozenIdentity,
    #[error("production launch is not authorized and has no frozen production identity")]
    ProductionNotAuthorized,
    #[error("required stock-enforcer capability is source-proven unsupported")]
    UnsupportedCapability,
    #[error("validation endpoints and public RPC must be loopback-only")]
    NonLoopback,
    #[error("RPC HTTP and WS addresses collide")]
    PortCollision,
    #[error("volume paths are non-absolute, aliased, outside the root, symlinked, or unavailable")]
    VolumePath,
    #[error("genesis bytes are absent or do not encode frozen chain identity")]
    Genesis,
    #[error("persistent Reth database could not be created or opened")]
    Database,
    #[error("raw signed transaction is malformed, noncanonical, or has an invalid signature")]
    MalformedTransaction,
    #[error("raw signed transaction violates frozen Drivechain policy: {0}")]
    TransactionPolicy(String),
    #[error("candidate package source returned absent, oversized, mismatched, or invalid data")]
    CandidateData,
}

/// Fully validates an untrusted content-addressed RPC response before it can
/// be passed to the durable BMM candidate store.
pub fn validate_candidate_package_response(
    expected_hash: Hash32,
    response: CandidatePackageStatus,
) -> Result<PersistedCandidate, DaemonConfigError> {
    let bytes = response.package_json.as_bytes();
    if response.candidate_hash != expected_hash
        || bytes.is_empty()
        || bytes.len() > MAX_CANDIDATE_PACKAGE_RPC_BYTES
        || Hash32::from(Sha256::digest(bytes)) != response.package_sha256
    {
        return Err(DaemonConfigError::CandidateData);
    }
    let candidate: PersistedCandidate =
        serde_json::from_slice(bytes).map_err(|_| DaemonConfigError::CandidateData)?;
    candidate
        .validate_for_identity(crate::bmm::BmmNetworkIdentity::default())
        .map_err(|_| DaemonConfigError::CandidateData)?;
    if candidate.candidate.hash != expected_hash {
        return Err(DaemonConfigError::CandidateData);
    }
    Ok(candidate)
}

/// Fetches one exact package from an untrusted loopback peer. Network and
/// decoding failures are indistinguishable from invalid candidate data and
/// therefore fail closed before BMM/controller/Reth mutation.
pub async fn fetch_candidate_package_from_rpc(
    endpoint: &str,
    expected_hash: Hash32,
) -> Result<PersistedCandidate, DaemonConfigError> {
    parent_rpc_socket(endpoint)?;
    let client = HttpClientBuilder::default()
        .max_response_size(u32::try_from(MAX_CANDIDATE_PACKAGE_RPC_BYTES).unwrap())
        .request_timeout(Duration::from_secs(10))
        .build(endpoint)
        .map_err(|_| DaemonConfigError::CandidateData)?;
    let response: CandidatePackageStatus = client
        .request(
            "drivechain_getCandidate",
            rpc_params![format!("0x{}", hex::encode(expected_hash))],
        )
        .await
        .map_err(|_| DaemonConfigError::CandidateData)?;
    validate_candidate_package_response(expected_hash, response)
}

/// Canonical-tree executor with pre-mutation, content-addressed candidate
/// acquisition. Peer bytes are never trusted: the package is fully validated
/// and persisted without controller registration before any parent unwind or
/// connect begins.
pub struct CandidateFetchingTreeExecutorV1<B> {
    inner: AssembledTreePlanExecutorV1<B>,
    endpoints: Vec<String>,
}

impl<B> CandidateFetchingTreeExecutorV1<B> {
    pub fn new(inner: AssembledTreePlanExecutorV1<B>, endpoints: Vec<String>) -> Self {
        Self { inner, endpoints }
    }

    pub const fn core(&self) -> &TreeLiveNodeCore {
        self.inner.core()
    }

    pub fn core_mut(&mut self) -> &mut TreeLiveNodeCore {
        self.inner.core_mut()
    }
}

impl<B: crate::parent_transport::CanonicalTreeBatchBackendV1> AuthenticatedTreePlanExecutorV1
    for CandidateFetchingTreeExecutorV1<B>
{
    fn controller(&self) -> &JournalStore {
        self.inner.controller()
    }

    fn canonical(&self) -> &crate::canonical_persistence::CanonicalCoordinator {
        self.inner.canonical()
    }

    fn ensure_candidate_packages<'a>(
        &'a mut self,
        records: &'a [drivechain_controller::journal::ParentRecord],
    ) -> TreeCandidateFuture<'a> {
        Box::pin(async move {
            let required = records
                .iter()
                .filter_map(|record| record.bmm_commitment)
                .collect::<BTreeSet<_>>();
            for candidate_hash in required {
                if self.inner.core().bmm().candidate(candidate_hash).is_some() {
                    continue;
                }
                let mut fetched = None;
                for endpoint in &self.endpoints {
                    if let Ok(candidate) =
                        fetch_candidate_package_from_rpc(endpoint, candidate_hash).await
                    {
                        fetched = Some(candidate);
                        break;
                    }
                }
                let candidate = fetched.ok_or(ParentTransportError::CandidateData)?;
                self.inner
                    .core_mut()
                    .ingest_candidate_package(candidate)
                    .map_err(ParentTransportError::Node)?;
            }
            Ok(())
        })
    }

    fn execute_records<'a>(
        &'a mut self,
        records: Vec<drivechain_controller::journal::ParentRecord>,
    ) -> TreePlanFuture<'a> {
        self.inner.execute_records(records)
    }

    fn execute_replacement<'a>(
        &'a mut self,
        disconnects: Vec<(Hash32, Vec<u8>)>,
        records: Vec<drivechain_controller::journal::ParentRecord>,
        unwind_target: CanonicalHead,
    ) -> TreeReplacementFuture<'a> {
        self.inner
            .execute_replacement(disconnects, records, unwind_target)
    }
}

pub fn validate_before_mutable_open(
    config: AssembledNodeConfigV1,
) -> Result<CheckedDaemonConfigV1, DaemonConfigError> {
    if config.version != ASSEMBLED_NODE_CONFIG_VERSION
        || config.chain_id != EVM_CHAIN_ID
        || config.sidechain_slot != SIDECHAIN_SLOT
        || config.protocol_version != BMM_PROTOCOL_VERSION
        || config.metadata_version != BMM_METADATA_VERSION
        || config.execution_witness_version != BMM_EXECUTION_WITNESS_VERSION
        || config.parent_interface_version != PARENT_ENFORCER_INTERFACE_VERSION
        || config.safe_parent_depth != BMM_SAFE_PARENT_DEPTH
        || config.finalized_parent_depth != BMM_FINALIZED_PARENT_DEPTH
        || config.finalized_parent_depth < config.safe_parent_depth
        || config.production_authorized
        || config.activation_height == 0
        || config.bootstrap_height >= config.activation_height
        || config.max_parent_history == 0
        || (config.bootstrap_height == 0 && config.bootstrap_hash != config.parent_genesis)
    {
        return Err(DaemonConfigError::FrozenIdentity);
    }
    if config.private_producer.is_some_and(|producer| {
        !config.required_parent_capabilities.bmm_submission
            || !config.required_parent_capabilities.bundle_broadcast
            || producer.bid_parent_atomic == 0
            || producer.maximum_transactions == 0
            || matches!(
                producer.beneficiary,
                SYSTEM_ADDRESS | WITHDRAWAL_SYSTEM_CONTRACT
            )
    }) {
        return Err(DaemonConfigError::FrozenIdentity);
    }
    if config.mode == DaemonModeV1::Production {
        return Err(DaemonConfigError::ProductionNotAuthorized);
    }
    if !allowed_parent_identity(
        &config.parent_network,
        &config.enforcer_network,
        config.parent_genesis,
        config.sidechain_proposal,
    ) {
        return Err(DaemonConfigError::FrozenIdentity);
    }
    if !config
        .required_parent_capabilities
        .supported(PINNED_STOCK_ENFORCER_CAPABILITIES)
    {
        return Err(DaemonConfigError::UnsupportedCapability);
    }
    if !config.rpc.http.ip().is_loopback()
        || !config.rpc.ws.ip().is_loopback()
        || !config.metrics.ip().is_loopback()
        || !endpoint_is_loopback(&config.parent_rpc_endpoint)
        || !endpoint_is_loopback(&config.enforcer_endpoint)
        || config
            .candidate_rpc_endpoints
            .iter()
            .any(|endpoint| !endpoint_is_loopback(endpoint))
        || config
            .candidate_rpc_endpoints
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != config.candidate_rpc_endpoints.len()
    {
        return Err(DaemonConfigError::NonLoopback);
    }
    if socket_addresses_collide(config.rpc.http, config.rpc.ws)
        || socket_addresses_collide(config.rpc.http, config.metrics)
        || socket_addresses_collide(config.rpc.ws, config.metrics)
    {
        return Err(DaemonConfigError::PortCollision);
    }
    let canonical_root = validate_volume_paths(&config.volumes)?;
    validate_genesis(&config.genesis_path)?;
    Ok(CheckedDaemonConfigV1 {
        config,
        canonical_root,
    })
}

fn socket_addresses_collide(left: SocketAddr, right: SocketAddr) -> bool {
    left.port() != 0 && left == right
}

pub fn validate_raw_transaction(bytes: &[u8]) -> Result<TransactionSigned, DaemonConfigError> {
    let transaction = TransactionSigned::decode_2718_exact(bytes)
        .map_err(|_| DaemonConfigError::MalformedTransaction)?;
    let sender = transaction
        .try_recover()
        .map_err(|_| DaemonConfigError::MalformedTransaction)?;
    let transaction_type = match transaction.tx_type() {
        TxType::Legacy if transaction.chain_id().is_none() => TransactionTypeV1::LegacyUnprotected,
        TxType::Legacy => TransactionTypeV1::LegacyEip155,
        TxType::Eip2930 => TransactionTypeV1::AccessList,
        TxType::Eip1559 => TransactionTypeV1::DynamicFee,
        TxType::Eip4844 => TransactionTypeV1::Blob,
        TxType::Eip7702 => TransactionTypeV1::SetCode,
    };
    validate_transaction_policy(
        EVM_CHAIN_ID,
        TransactionValidationInputV1 {
            transaction_type,
            chain_id: transaction.chain_id(),
            sender: *sender.0,
        },
    )
    .map_err(|error| DaemonConfigError::TransactionPolicy(error.to_string()))?;
    Ok(transaction)
}

pub fn pinned_reth_node_config(
    checked: &CheckedDaemonConfigV1,
) -> Result<NodeConfig<ChainSpec>, DaemonConfigError> {
    let genesis_bytes =
        fs::read(&checked.config.genesis_path).map_err(|_| DaemonConfigError::Genesis)?;
    let genesis: Genesis =
        serde_json::from_slice(&genesis_bytes).map_err(|_| DaemonConfigError::Genesis)?;
    let chain_spec = Arc::new(ChainSpec::from(genesis));
    if chain_spec.chain.id() != EVM_CHAIN_ID {
        return Err(DaemonConfigError::Genesis);
    }
    let datadir = DatadirArgs {
        datadir: MaybePlatformPath::<DataDirPath>::from(checked.config.volumes.reth_data.clone()),
        static_files_path: Some(checked.config.volumes.reth_data.join("static")),
        rocksdb_path: Some(checked.config.volumes.reth_data.join("rocksdb")),
        pprof_dumps_path: Some(checked.config.volumes.reth_data.join("pprof")),
    };
    let mut rpc =
        RpcServerArgs::default()
            .with_http()
            .with_ws()
            .with_api(RpcModuleSelection::from_iter(
                RPC_COMPATIBILITY_V1.standard_modules.iter().cloned(),
            ));
    rpc.http_addr = checked.config.rpc.http.ip();
    rpc.http_port = checked.config.rpc.http.port();
    rpc.ws_addr = checked.config.rpc.ws.ip();
    rpc.ws_port = checked.config.rpc.ws.port();
    rpc.ipcdisable = true;
    rpc.disable_auth_server = true;

    let mut node = NodeConfig::new(chain_spec)
        .with_datadir_args(datadir)
        .with_rpc(rpc);
    node.metrics.prometheus = Some(checked.config.metrics);
    node.network.discovery.disable_discovery = true;
    node.network.addr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    node.network.port = 0;
    node.network.trusted_only = true;
    node.network.bootnodes = Some(Vec::new());
    node.network.no_persist_peers = true;
    node.network.disable_tx_gossip = true;
    node.engine
        .always_process_payload_attributes_on_canonical_head = true;
    node.engine.allow_unwind_canonical_header = true;
    // Controller and sidecar state may advance only after the corresponding
    // Reth block is durable. Keeping even one accepted Drivechain block solely
    // in Reth's overlay would deadlock the cross-layer commit protocol.
    node.engine.persistence_threshold = 0;
    node.engine.persistence_backpressure_threshold = 1;
    node.engine.memory_block_buffer_target = 0;
    Ok(node)
}

/// Opens the one persistent Reth database owned by the assembled daemon.
/// This is deliberately separate from configuration validation so every
/// identity, capability, endpoint, path and genesis check completes before
/// the first mutable filesystem operation.
pub fn open_persistent_reth_database(
    checked: &CheckedDaemonConfigV1,
) -> Result<reth_db::DatabaseEnv, DaemonConfigError> {
    let root = &checked.config.volumes.reth_data;
    fs::create_dir_all(root).map_err(|_| DaemonConfigError::Database)?;
    reth_db::init_db(root.join("db"), reth_db::mdbx::DatabaseArguments::default())
        .map_err(|_| DaemonConfigError::Database)
}

/// Waits until the RocksDB instance owned by the stopped Reth node can be
/// opened exclusively again. `wait_for_node_exit` resolves before RocksDB's
/// final background owners are necessarily dropped, so returning earlier
/// would make an immediate process restart nondeterministically fail on its
/// lock file.
async fn wait_for_rocksdb_release(path: &Path) -> Result<(), DaemonConfigError> {
    const RELEASE_TIMEOUT: Duration = Duration::from_secs(5);
    const RETRY_INTERVAL: Duration = Duration::from_millis(25);

    let deadline = tokio::time::Instant::now() + RELEASE_TIMEOUT;
    loop {
        match RocksDBBuilder::new(path).with_default_tables().build() {
            Ok(provider) => {
                drop(provider);
                return Ok(());
            }
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(RETRY_INTERVAL).await;
            }
            Err(_) => return Err(DaemonConfigError::Database),
        }
    }
}

pub const fn block_environment_config_v1() -> BlockEnvironmentConfigV1 {
    BlockEnvironmentConfigV1 {
        version: BLOCK_ENVIRONMENT_VERSION,
        chain_id: EVM_CHAIN_ID,
        fork_identifier: ForkIdentifierV1::Prague,
        gas_limit: 30_000_000,
        production_gates: BlockEnvironmentProductionGatesV1 {
            blob_fields_resolved: false,
            parent_beacon_block_root_resolved: false,
            execution_requests_resolved: false,
        },
        production_authorized: false,
    }
}

/// Runs the complete private verifier daemon on the supported Reth SDK path.
/// Configuration and authenticated parent identity are checked before mutable
/// consensus state is opened. This entrypoint never produces public blocks and
/// exposes no Drivechain mutation method.
pub async fn run_private_verifying_daemon_v1(
    config: AssembledNodeConfigV1,
    credentials: ParentRpcCredentialsV1,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> eyre::Result<u64> {
    let checked = validate_before_mutable_open(config)?;
    let parent_config = checked.parent_transport_config();
    let node_config = pinned_reth_node_config(&checked)?;
    let paths = PersistentLiveNodePaths {
        controller: checked.config.volumes.controller.clone(),
        canonical: checked.config.volumes.canonical.clone(),
        bmm: checked.config.volumes.bmm.clone(),
    };

    let initial = JournalStore::open(&paths.controller, LOCAL_DEV_MANIFEST_ID, SIDECHAIN_SLOT)?;
    let rpc_view = JournalRpcViewV1::new(initial.journal());
    drop(initial);

    let database = open_persistent_reth_database(&checked)?;
    let runtime = reth_tasks::RuntimeBuilder::new(reth_tasks::RuntimeConfig::default().with_tokio(
        reth_tasks::TokioConfig::existing_handle(tokio::runtime::Handle::current()),
    ))
    .build()?;
    let (ingress, payload_service) = drivechain_payload_service(8);
    let rpc_view_for_node = rpc_view.clone();
    let handle = NodeBuilder::new(node_config)
        .with_database(database)
        .with_launch_context(runtime.clone())
        .node(DrivechainNodeV1::new(payload_service))
        .extend_rpc_modules(move |ctx| {
            ctx.modules
                .merge_configured(drivechain_rpc::read_only_rpc_module(Arc::new(
                    rpc_view_for_node,
                ))?)?;
            Ok(())
        })
        .launch()
        .await?;

    type RuntimeNodeTypes = NodeTypesWithDBAdapter<DrivechainNodeV1, reth_db::DatabaseEnv>;
    let tree = RethCanonicalTreePortV1::new(
        ingress,
        handle.node.add_ons_handle.beacon_engine_handle.clone(),
    );
    let durable = RethDurableCanonicalView::new(&handle.node.provider);
    let (core, _) = TreeLiveNodeCore::open(
        &mut RethDurableCanonicalView::new(&handle.node.provider),
        &paths,
        LOCAL_DEV_MANIFEST_ID,
    )?;
    rpc_view.refresh(core.controller().journal())?;
    rpc_view.refresh_candidates(core.bmm())?;
    let backend = RethCanonicalTreeBackendV1::new(RethCanonicalTreeBackendConfigV1 {
        rehydrator: EthereumExecutedBlockRehydrator::new(
            &handle.node.provider,
            block_environment_config_v1(),
        ),
        database: &durable,
        provider: &handle.node.provider,
        pool: &handle.node.pool,
        tree: &tree,
        notification_state: handle.node.provider.canonical_in_memory_state(),
        notifications: handle.node.provider.subscribe_to_canonical_state(),
        persisted: handle.node.provider.subscribe_persisted_block(),
        marker_path: checked.canonical_root.join("tree-transition-v1.json"),
        notification_timeout: Duration::from_secs(30),
        rpc_head: || -> Result<CanonicalHead, std::io::Error> {
            let number = handle
                .node
                .provider
                .last_block_number()
                .map_err(std::io::Error::other)?;
            let hash = handle
                .node
                .provider
                .block_hash(number)
                .map_err(std::io::Error::other)?
                .ok_or_else(|| std::io::Error::other("RPC canonical hash missing"))?;
            let header = handle
                .node
                .provider
                .header_by_number(number)
                .map_err(std::io::Error::other)?
                .ok_or_else(|| std::io::Error::other("RPC canonical header missing"))?;
            Ok(CanonicalHead {
                hash: hash.0,
                number,
                state_root: header.state_root.0,
                receipts_root: header.receipts_root.0,
            })
        },
        node: PhantomData::<RuntimeNodeTypes>,
    });
    let candidate_rpc_endpoints = checked.config.candidate_rpc_endpoints.clone();
    let mut executor = CandidateFetchingTreeExecutorV1::new(
        AssembledTreePlanExecutorV1::new(core, backend),
        candidate_rpc_endpoints,
    );
    let parent = BitcoinParentRpc::new(HttpJsonRpc::new(
        parent_rpc_socket(&checked.config.parent_rpc_endpoint)?,
        credentials.username,
        credentials.password,
        Duration::from_secs(10),
    ));
    let mut transport =
        StockEnforcerTransportV1::connect(&checked.config.enforcer_endpoint, parent, parent_config)
            .await?;
    transport.reconcile_tree(&mut executor).await?;
    rpc_view.refresh(executor.core().controller().journal())?;
    publish_operational_metrics(executor.core(), true);
    let producer = checked.config.private_producer;
    let event_result: eyre::Result<u64> = async {
        let mut applied = 0_u64;
        let mut next_production = tokio::time::Instant::now() + Duration::from_secs(1);
        // Keep one stock-enforcer subscription alive for the lifetime of the
        // daemon loop. Recreating and cancelling the stream on every polling
        // timeout can lose a notification between subscriptions and also
        // degenerates into a hot reconnect loop when the server immediately
        // completes its initial response. Stream events remain triggers only:
        // `apply_stream_event_tree` still performs authoritative range replay
        // and authenticates every parent transition before mutation.
        let mut parent_stream = transport.subscribe().await?;
        loop {
            if *shutdown.borrow() {
                break Ok(applied);
            }
            match tokio::time::timeout(Duration::from_millis(250), parent_stream.next()).await {
                Ok(Ok(Some(event))) => {
                    let outcome = transport
                        .apply_stream_event_tree(&mut executor, event)
                        .await?;
                    if matches!(outcome, ParentReconcileOutcome::Replaced { .. }) {
                        counter!("drivechain_parent_reorgs_total").increment(1);
                    }
                    applied = applied
                        .checked_add(1)
                        .ok_or(ParentTransportError::Evidence)?;
                    rpc_view.refresh(executor.core().controller().journal())?;
                    publish_operational_metrics(executor.core(), true);
                }
                Ok(Ok(None)) => {
                    break Err(ParentTransportError::Adapter(
                        drivechain_adapter::AdapterError::Unavailable,
                    )
                    .into());
                }
                Ok(Err(error)) => break Err(error.into()),
                Err(_) => {}
            }
            let Some(producer) = producer else {
                continue;
            };
            if tokio::time::Instant::now() < next_production {
                continue;
            }
            next_production = tokio::time::Instant::now() + Duration::from_secs(1);
            let bundle_registration = {
                let journal = executor.core().controller().journal();
                let active_m6id = journal.core().monetary.active_m6id()?;
                match active_m6id {
                    Some(m6id) => {
                        let bundle_id = journal
                            .core()
                            .monetary
                            .bundle_id_by_m6id(m6id)
                            .ok_or_else(|| eyre::eyre!("SAFE_HALT active M6 has no bundle"))?;
                        let evidence = journal
                            .core()
                            .bundle_evidence
                            .get(&hex::encode(bundle_id))
                            .ok_or_else(|| eyre::eyre!("SAFE_HALT active M6 evidence is absent"))?;
                        if evidence.submitted_at.is_none() && !evidence.broadcast_attempted {
                            let raw = journal
                                .core()
                                .monetary
                                .bundle(&bundle_id)
                                .ok_or_else(|| eyre::eyre!("SAFE_HALT active bundle is absent"))?
                                .bundle
                                .raw_parent_transaction
                                .clone();
                            Some((bundle_id, raw, false))
                        } else {
                            None
                        }
                    }
                    None => match journal.select_next_withdrawal_bundle()? {
                        Some(selected) => {
                            let bundle_id = selected.bundle.id()?;
                            Some((
                                bundle_id,
                                selected.bundle.raw_parent_transaction.clone(),
                                true,
                            ))
                        }
                        None => None,
                    },
                }
            };
            if let Some((bundle_id, raw_parent_transaction, add_bundle)) = bundle_registration {
                let mut transitions = Vec::with_capacity(2);
                if add_bundle {
                    let bundle = executor
                        .core()
                        .controller()
                        .journal()
                        .select_next_withdrawal_bundle()?
                        .ok_or_else(|| eyre::eyre!("SAFE_HALT withdrawal selection changed"))?
                        .bundle;
                    if bundle.id()? != bundle_id
                        || bundle.raw_parent_transaction != raw_parent_transaction
                    {
                        break Err(eyre::eyre!(
                            "SAFE_HALT deterministic withdrawal selection changed"
                        ));
                    }
                    transitions.push(Transition::AddBundle { bundle });
                }
                transitions.push(Transition::MarkBundleBroadcastAttempt { bundle_id });
                executor
                    .core_mut()
                    .controller_mut()
                    .apply_batch(&transitions)?;
                rpc_view.refresh(executor.core().controller().journal())?;
                if let Err(error) = transport.broadcast_bundle(raw_parent_transaction).await {
                    break Err(error.into());
                }
                executor
                    .core_mut()
                    .controller_mut()
                    .apply(Transition::MarkBundleBroadcastAcknowledged { bundle_id })?;
                rpc_view.refresh(executor.core().controller().journal())?;
                publish_operational_metrics(executor.core(), true);
            }
            let previous_cursor = match executor
                .core()
                .controller()
                .journal()
                .core()
                .canonical_evm_head
            {
                Some(head) => {
                    executor
                        .core()
                        .bmm()
                        .candidate(head)
                        .ok_or_else(|| {
                            eyre::eyre!("SAFE_HALT canonical candidate package is absent")
                        })?
                        .execution_witness
                        .current_cursor
                }
                None => Cursor {
                    parent_height: 0,
                    parent_hash: [0; 32],
                    event_index: 0,
                },
            };
            let plan = execution_plan_since(executor.core().controller(), previous_cursor)?;
            let parent_number = handle.node.provider.last_block_number()?;
            let next_number = parent_number
                .checked_add(1)
                .ok_or_else(|| eyre::eyre!("SAFE_HALT EVM height overflow"))?;
            let parent_hash = handle
                .node
                .provider
                .block_hash(parent_number)?
                .ok_or_else(|| eyre::eyre!("SAFE_HALT canonical EVM parent is absent"))?;
            let expected_parent_evm_hash = if next_number == 1 {
                [0; 32]
            } else {
                parent_hash.0
            };
            let matching_candidates = executor
                .core()
                .controller()
                .journal()
                .core()
                .candidates
                .values()
                .filter(|candidate| {
                    candidate.parent_anchor == plan.batch.parent_hash
                        && candidate.parent_evm_hash == expected_parent_evm_hash
                        && candidate.number == next_number
                })
                .count();
            if matching_candidates > 1 {
                break Err(eyre::eyre!(
                    "SAFE_HALT multiple candidates exist for one production context"
                ));
            }
            if matching_candidates == 1 {
                continue;
            }
            // Do not open a second production window for the same EVM height
            // while a prior bid is still outstanding. Parent tip can advance
            // between bid submission and BMM import; re-bidding for height N
            // with a new parent_anchor creates competing BMMs and stuck crash
            // markers (PendingMarker) during import.
            let outstanding_for_height = executor
                .core()
                .controller()
                .journal()
                .core()
                .candidates
                .values()
                .filter(|candidate| candidate.number == next_number)
                .count();
            if outstanding_for_height > 0 {
                continue;
            }
            let transactions =
                freeze_best_transactions(&handle.node.pool, producer.maximum_transactions);
            let candidate = build_candidate(
                &handle.node.provider,
                executor.core().controller(),
                block_environment_config_v1(),
                plan,
                Address::from(producer.beneficiary),
                transactions,
            )?;
            EthereumExecutedBlockRehydrator::new(
                &handle.node.provider,
                block_environment_config_v1(),
            )
            .rehydrate(&candidate)?;
            executor.core_mut().prepare_candidate(candidate.clone())?;
            rpc_view.refresh_candidates(executor.core().bmm())?;
            let side_height = u32::try_from(candidate.candidate.number)
                .map_err(|_| eyre::eyre!("SAFE_HALT EVM height exceeds BMM encoding"))?;
            if let Err(error) = transport
                .submit_bid_core(
                    executor.core_mut(),
                    BidRequest {
                        candidate_hash: candidate.candidate.hash,
                        side_height,
                        value_parent_atomic: producer.bid_parent_atomic,
                        previous_side_hash: candidate.candidate.parent_evm_hash,
                    },
                )
                .await
            {
                counter!("drivechain_bmm_submission_failures_total").increment(1);
                break Err(error.into());
            }
            rpc_view.refresh(executor.core().controller().journal())?;
            publish_operational_metrics(executor.core(), true);
        }
    }
    .await;
    let graceful_shutdown = runtime.initiate_graceful_shutdown()?;
    drop(transport);
    drop(executor);
    drop(graceful_shutdown.await);
    drop(tree);
    handle.wait_for_node_exit().await?;
    drop(runtime);
    wait_for_rocksdb_release(&checked.config.volumes.reth_data.join("rocksdb")).await?;
    event_result
}

/// Publishes the consensus-derived portion of the frozen operational metric
/// contract. Values are recomputed from durable state after each converged
/// transition; no metric is used as consensus input.
fn publish_operational_metrics(core: &TreeLiveNodeCore, rpc_healthy: bool) {
    let controller = core.controller();
    let journal = controller.journal();
    let supply = journal.supply();
    let accounted = supply
        .successful_withdrawals
        .checked_add(supply.parent_fees)
        .and_then(|value| value.checked_add(supply.liquid))
        .and_then(|value| value.checked_add(supply.pending));
    let divergence = accounted
        .map(|value| value.abs_diff(supply.deposits))
        .unwrap_or(u64::MAX);
    let halted = journal.core().halted.is_some();
    let parent_disagreement = matches!(
        journal.core().halted.as_ref(),
        Some(&drivechain_controller::journal::HaltReason::ParentDisagreement)
    );

    gauge!("drivechain_parent_enforcer_disagreement").set(u8::from(parent_disagreement) as f64);
    // A successful reconciliation returns only after the authenticated parent
    // cursor has converged. During reconciliation the previous value remains
    // visible instead of advertising unverified progress.
    gauge!("drivechain_parent_cursor_lag_blocks").set(0.0);
    gauge!("drivechain_supply_divergence_parent_atomic").set(divergence as f64);
    gauge!("drivechain_ctip_mismatch").set(u8::from(journal.verify_ctip().is_err()) as f64);
    let parent_height = journal
        .core()
        .parents
        .last()
        .map_or(0, |record| record.height);
    let bundle_age = journal
        .core()
        .bundle_evidence
        .values()
        .filter(|evidence| evidence.terminal.is_none())
        .filter_map(|evidence| evidence.submitted_at)
        .map(|cursor| parent_height.saturating_sub(cursor.parent_height))
        .max()
        .unwrap_or(0);
    gauge!("drivechain_bundle_age_blocks").set(bundle_age as f64);
    gauge!("drivechain_controller_halted").set(u8::from(halted) as f64);
    gauge!("drivechain_store_generation").set(controller.generation() as f64);
    gauge!("drivechain_rpc_healthy").set(u8::from(rpc_healthy) as f64);
}

fn parent_rpc_socket(endpoint: &str) -> Result<SocketAddr, DaemonConfigError> {
    endpoint
        .strip_prefix("http://")
        .and_then(|authority| authority.parse().ok())
        .filter(|address: &SocketAddr| address.ip().is_loopback())
        .ok_or(DaemonConfigError::NonLoopback)
}

/// Compile-checked pinned API surface. It proves the configured database,
/// components, standard RPC add-ons, and task runtime compose under Reth 2.2.0.
///
/// It intentionally does not launch and is not the assembled import path. The
/// accepted tree path uses `DrivechainPayloadServiceBuilder` with a custom
/// payload type whose `executed_block()` is present; the standard Ethereum
/// payload type used here returns `None`.
pub fn compile_checked_node_builder(
    config: NodeConfig<ChainSpec>,
    database: reth_db::DatabaseEnv,
    runtime: reth_tasks::Runtime,
) {
    let _builder = NodeBuilder::new(config)
        .with_database(database)
        .with_launch_context(runtime)
        .with_types::<EthereumNode>()
        .with_components(EthereumNode::components())
        .with_add_ons(EthereumAddOns::default())
        .check_launch();
}

pub const fn launch_boundary() -> Result<(), DaemonConfigError> {
    Ok(())
}

fn validate_genesis(path: &Path) -> Result<(), DaemonConfigError> {
    if !path.is_absolute()
        || !path
            .symlink_metadata()
            .map_err(|_| DaemonConfigError::Genesis)?
            .file_type()
            .is_file()
    {
        return Err(DaemonConfigError::Genesis);
    }
    let bytes = fs::read(path).map_err(|_| DaemonConfigError::Genesis)?;
    let genesis: Genesis =
        serde_json::from_slice(&bytes).map_err(|_| DaemonConfigError::Genesis)?;
    if genesis
        .alloc
        .get(&Address::from(WITHDRAWAL_SYSTEM_CONTRACT))
        .and_then(|account| account.code.as_ref())
        .is_none_or(|code| {
            Sha256::digest(code.as_ref()).as_slice() != WITHDRAWAL_PORTAL_RUNTIME_SHA256
        })
    {
        return Err(DaemonConfigError::Genesis);
    }
    let chain_spec = ChainSpec::from(genesis);
    if chain_spec.chain.id() != EVM_CHAIN_ID
        || chain_spec.genesis().gas_limit != 30_000_000
        || chain_spec.genesis().base_fee_per_gas != Some(1_000_000_000)
    {
        return Err(DaemonConfigError::Genesis);
    }
    Ok(())
}

fn validate_volume_paths(volumes: &DaemonVolumesV1) -> Result<PathBuf, DaemonConfigError> {
    if !volumes.root.is_absolute()
        || volumes
            .root
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(DaemonConfigError::VolumePath);
    }
    let metadata = volumes
        .root
        .symlink_metadata()
        .map_err(|_| DaemonConfigError::VolumePath)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(DaemonConfigError::VolumePath);
    }
    let root = volumes
        .root
        .canonicalize()
        .map_err(|_| DaemonConfigError::VolumePath)?;
    let paths = [
        (&volumes.reth_data, true),
        (&volumes.controller, false),
        (&volumes.canonical, false),
        (&volumes.bmm, false),
    ];
    let mut unique = BTreeSet::new();
    for (path, directory) in paths {
        let relative = path
            .strip_prefix(&volumes.root)
            .map_err(|_| DaemonConfigError::VolumePath)?;
        let resolved_path = root.join(relative);
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, Component::ParentDir))
            || !unique.insert(resolved_path.clone())
        {
            return Err(DaemonConfigError::VolumePath);
        }
        match resolved_path.symlink_metadata() {
            Ok(metadata)
                if metadata.file_type().is_symlink()
                    || (directory && !metadata.is_dir())
                    || (!directory && !metadata.is_file()) =>
            {
                return Err(DaemonConfigError::VolumePath);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let parent = resolved_path
                    .parent()
                    .ok_or(DaemonConfigError::VolumePath)?;
                let parent_metadata = parent
                    .symlink_metadata()
                    .map_err(|_| DaemonConfigError::VolumePath)?;
                if !parent_metadata.is_dir() || parent_metadata.file_type().is_symlink() {
                    return Err(DaemonConfigError::VolumePath);
                }
            }
            Err(_) => return Err(DaemonConfigError::VolumePath),
        }
        let mut cursor = resolved_path.as_path();
        while cursor != root {
            if let Ok(metadata) = cursor.symlink_metadata()
                && metadata.file_type().is_symlink()
            {
                return Err(DaemonConfigError::VolumePath);
            }
            cursor = cursor.parent().ok_or(DaemonConfigError::VolumePath)?;
        }
    }
    Ok(root)
}

fn endpoint_is_loopback(endpoint: &str) -> bool {
    let Some(authority) = endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = authority.split('/').next().unwrap_or_default();
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    host == "localhost"
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        time::{SystemTime, UNIX_EPOCH},
    };

    use jsonrpsee::{core::client::ClientT, rpc_params};

    use super::*;

    struct Fixture {
        root: PathBuf,
        config: AssembledNodeConfigV1,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn fixture(label: &str) -> Fixture {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "evmdc-daemon-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let genesis_path = root.join("genesis.json");
        fs::write(
            &genesis_path,
            include_bytes!("../../../manifests/reth-v0.1-testnet-genesis.json"),
        )
        .unwrap();
        let config = AssembledNodeConfigV1 {
            version: ASSEMBLED_NODE_CONFIG_VERSION,
            mode: DaemonModeV1::IsolatedValidation,
            production_authorized: false,
            chain_id: EVM_CHAIN_ID,
            sidechain_slot: SIDECHAIN_SLOT,
            protocol_version: BMM_PROTOCOL_VERSION,
            metadata_version: BMM_METADATA_VERSION,
            execution_witness_version: BMM_EXECUTION_WITNESS_VERSION,
            parent_interface_version: PARENT_ENFORCER_INTERFACE_VERSION,
            safe_parent_depth: BMM_SAFE_PARENT_DEPTH,
            finalized_parent_depth: BMM_FINALIZED_PARENT_DEPTH,
            parent_network: "local-dev".into(),
            enforcer_network: "NETWORK_SIGNET".into(),
            parent_genesis: LOCAL_DEV_PARENT_GENESIS,
            sidechain_proposal: LOCAL_DEV_PROPOSAL,
            activation_height: 1,
            bootstrap_height: 0,
            bootstrap_hash: LOCAL_DEV_PARENT_GENESIS,
            max_parent_history: 4_096,
            genesis_path,
            parent_rpc_endpoint: "http://127.0.0.1:18443".into(),
            enforcer_endpoint: "http://[::1]:50051".into(),
            candidate_rpc_endpoints: Vec::new(),
            volumes: DaemonVolumesV1 {
                root: root.clone(),
                reth_data: root.join("reth"),
                controller: root.join("controller.json"),
                canonical: root.join("canonical.json"),
                bmm: root.join("bmm.json"),
            },
            rpc: DaemonRpcV1 {
                http: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18545),
                ws: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 18546),
            },
            metrics: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18547),
            required_parent_capabilities: RequiredParentCapabilitiesV1 {
                historical_ranges: true,
                connect_disconnect_stream: true,
                ctip: true,
                bmm_lookup: true,
                bmm_submission: true,
                bundle_broadcast: true,
                bundle_details: false,
                bid_status_lookup: false,
            },
            private_producer: None,
        };
        Fixture { root, config }
    }

    #[test]
    fn exact_validation_config_builds_pinned_node_config_without_mutation() {
        let fixture = fixture("valid");
        let checked = validate_before_mutable_open(fixture.config.clone()).unwrap();
        let node = pinned_reth_node_config(&checked).unwrap();
        assert_eq!(node.chain.chain.id(), EVM_CHAIN_ID);
        assert!(node.network.discovery.disable_discovery);
        assert!(node.network.addr.is_loopback());
        assert_eq!(node.network.port, 0);
        assert!(node.network.trusted_only);
        assert!(node.network.disable_tx_gossip);
        assert!(
            node.engine
                .always_process_payload_attributes_on_canonical_head
        );
        assert!(node.engine.allow_unwind_canonical_header);
        assert_eq!(node.engine.persistence_threshold, 0);
        assert_eq!(node.engine.persistence_backpressure_threshold, 1);
        assert_eq!(node.engine.memory_block_buffer_target, 0);
        assert!(node.rpc.http);
        assert!(node.rpc.ws);
        assert!(node.rpc.ipcdisable);
        assert!(node.rpc.disable_auth_server);
        assert_eq!(node.metrics.prometheus, Some(checked.config().metrics));
        assert!(!checked.config().volumes.reth_data.exists());
        let parent = checked.parent_transport_config();
        assert_eq!(parent.expected.parent_genesis, LOCAL_DEV_PARENT_GENESIS);
        assert_eq!(parent.expected.slot, SIDECHAIN_SLOT);
        assert_eq!(parent.expected.proposal_hash, LOCAL_DEV_PROPOSAL);
        assert_eq!(parent.expected_activation_height, 1);
        assert_eq!(parent.bootstrap_height, 0);
        assert_eq!(parent.bootstrap_hash, LOCAL_DEV_PARENT_GENESIS);
        assert_eq!(parent.max_history, 4_096);
        assert_eq!(launch_boundary(), Ok(()));
    }

    #[test]
    fn candidate_sources_are_explicit_unique_and_loopback_only_in_private_mode() {
        let mut fixture = fixture("candidate-sources");
        fixture.config.candidate_rpc_endpoints = vec!["http://127.0.0.1:28545".into()];
        assert!(validate_before_mutable_open(fixture.config.clone()).is_ok());

        fixture
            .config
            .candidate_rpc_endpoints
            .push("http://127.0.0.1:28545".into());
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::NonLoopback)
        );

        fixture.config.candidate_rpc_endpoints = vec!["http://192.0.2.1:28545".into()];
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::NonLoopback)
        );
    }

    #[test]
    fn metrics_endpoint_is_loopback_only_and_cannot_alias_rpc() {
        let mut fixture = fixture("metrics-endpoint");
        fixture.config.metrics = "192.0.2.1:19000".parse().unwrap();
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::NonLoopback)
        );

        fixture.config.metrics = fixture.config.rpc.http;
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::PortCollision)
        );
    }

    #[tokio::test]
    async fn assembled_drivechain_node_launches_custom_payload_rpc_and_pool() {
        let mut fixture = fixture("assembled-node");
        fixture.config.rpc.http.set_port(0);
        fixture.config.rpc.ws.set_port(0);
        fixture.config.metrics.set_port(0);
        let checked = validate_before_mutable_open(fixture.config.clone()).unwrap();
        let node_config = pinned_reth_node_config(&checked).unwrap();
        let (ingress, payload_service) = crate::payload_service::drivechain_payload_service(8);
        let database = open_persistent_reth_database(&checked).unwrap();
        let rpc_view = JournalRpcViewV1::new(&Journal::new(SIDECHAIN_SLOT));
        let rpc_view_for_node = rpc_view.clone();
        let handle = NodeBuilder::new(node_config)
            .with_database(database)
            .with_launch_context(reth_tasks::Runtime::test())
            .node(DrivechainNodeV1::new(payload_service))
            .extend_rpc_modules(move |ctx| {
                ctx.modules
                    .merge_configured(drivechain_rpc::read_only_rpc_module(Arc::new(
                        rpc_view_for_node,
                    ))?)?;
                Ok(())
            })
            .launch()
            .await
            .unwrap();

        assert_eq!(handle.node.chain_spec().chain.id(), EVM_CHAIN_ID);
        assert!(handle.node.rpc_server_handle().http_local_addr().is_some());
        assert!(handle.node.rpc_server_handle().ws_local_addr().is_some());
        assert!(handle.node.config.rpc.disable_auth_server);
        assert!(handle.node.config.network.disable_tx_gossip);
        let rpc = handle.node.rpc_server_handle().http_client().unwrap();
        let supply: SupplySnapshot = rpc
            .request("drivechain_getSupply", rpc_params![])
            .await
            .unwrap();
        assert_eq!(supply, SupplySnapshot::default());
        let chain_id: String = rpc.request("eth_chainId", rpc_params![]).await.unwrap();
        assert_eq!(chain_id, format!("0x{EVM_CHAIN_ID:x}"));

        let genesis = handle.node.chain_spec().sealed_genesis_header();
        let recovered =
            reth_ethereum::primitives::SealedBlock::<reth_ethereum::Block>::from_sealed_parts(
                genesis.clone(),
                Default::default(),
            )
            .try_recover()
            .unwrap();
        let executed = reth_chain_state::ExecutedBlock::new(
            Arc::new(recovered),
            Arc::new(reth_execution_types::BlockExecutionOutput::default()),
            reth_chain_state::ComputedTrieData::default(),
        );
        ingress
            .insert_executed(executed, alloy_primitives::U256::ZERO)
            .await
            .unwrap();

        let tree = crate::payload_service::RethCanonicalTreePortV1::new(
            ingress,
            handle.node.add_ons_handle.beacon_engine_handle.clone(),
        );
        let forkchoice = alloy_rpc_types_engine::ForkchoiceState {
            head_block_hash: genesis.hash(),
            safe_block_hash: genesis.hash(),
            finalized_block_hash: genesis.hash(),
        };
        let prevalidated = crate::payload_service::PrevalidatedForkchoiceV1::new(
            forkchoice,
            genesis.hash(),
            &[genesis.hash()],
        )
        .unwrap();
        tree.fork_choice_updated(prevalidated).await.unwrap();
    }

    #[test]
    fn production_identity_capability_and_network_fail_before_mutation() {
        let mut fixture = fixture("production");
        fixture.config.mode = DaemonModeV1::Production;
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::ProductionNotAuthorized)
        );
        fixture.config.mode = DaemonModeV1::IsolatedValidation;
        fixture.config.required_parent_capabilities.bundle_details = true;
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::UnsupportedCapability)
        );
        fixture.config.required_parent_capabilities.bundle_details = false;
        fixture.config.rpc.http = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 18545);
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::NonLoopback)
        );

        fixture.config.rpc.http = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18545);
        let mut genesis: serde_json::Value =
            serde_json::from_slice(&fs::read(&fixture.config.genesis_path).unwrap()).unwrap();
        genesis["alloc"]["0x0000000000000000000000000000000000000800"]
            .as_object_mut()
            .unwrap()
            .remove("code");
        fs::write(
            &fixture.config.genesis_path,
            serde_json::to_vec_pretty(&genesis).unwrap(),
        )
        .unwrap();
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::Genesis)
        );
    }

    #[test]
    fn regtest_parent_identity_is_accepted_for_private_verification() {
        let mut fixture = fixture("regtest-identity");
        fixture.config.parent_network = "local-regtest".into();
        fixture.config.enforcer_network = "NETWORK_REGTEST".into();
        fixture.config.parent_genesis = REGTEST_PARENT_GENESIS;
        fixture.config.bootstrap_hash = REGTEST_PARENT_GENESIS;
        fixture.config.activation_height = 13;
        fixture.config.bootstrap_height = 0;
        assert!(validate_before_mutable_open(fixture.config.clone()).is_ok());

        // Wrong genesis for regtest network → reject.
        fixture.config.parent_genesis = LOCAL_DEV_PARENT_GENESIS;
        fixture.config.bootstrap_hash = LOCAL_DEV_PARENT_GENESIS;
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::FrozenIdentity)
        );

        // Mixed signet/regtest labels → reject.
        fixture.config.parent_network = "local-regtest".into();
        fixture.config.enforcer_network = "NETWORK_SIGNET".into();
        fixture.config.parent_genesis = REGTEST_PARENT_GENESIS;
        fixture.config.bootstrap_hash = REGTEST_PARENT_GENESIS;
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::FrozenIdentity)
        );
    }

    #[test]
    fn collisions_escape_paths_and_symlinks_fail_closed() {
        let mut fixture = fixture("paths");
        fixture.config.rpc.ws = fixture.config.rpc.http;
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::PortCollision)
        );
        fixture.config.rpc.ws.set_port(18546);
        fixture.config.volumes.bmm = fixture.config.volumes.controller.clone();
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::VolumePath)
        );
        fixture.config.volumes.bmm = fixture.root.join("../escaped.json");
        assert_eq!(
            validate_before_mutable_open(fixture.config.clone()),
            Err(DaemonConfigError::VolumePath)
        );
    }

    #[test]
    fn malformed_wrong_chain_and_unprotected_transactions_are_rejected() {
        assert_eq!(
            validate_raw_transaction(&[]),
            Err(DaemonConfigError::MalformedTransaction)
        );
        let wrong_chain = alloy_primitives::hex!(
            "02f876820a28808477359400847735940082520894ab0840c0e43688012c1adb0f5e3fc665188f83d28a029d394a5d630544000080c080a0a044076b7e67b5deecc63f61a8d7913fab86ca365b344b5759d1fe3563b4c39ea019eab979dd000da04dfc72bb0377c092d30fd9e1cab5ae487de49586cc8b0090"
        );
        assert!(matches!(
            validate_raw_transaction(&wrong_chain),
            Err(DaemonConfigError::TransactionPolicy(message))
                if message.contains("chain ID")
        ));
        assert_eq!(
            validate_transaction_policy(
                EVM_CHAIN_ID,
                TransactionValidationInputV1 {
                    transaction_type: TransactionTypeV1::LegacyUnprotected,
                    chain_id: None,
                    sender: [1; 20],
                },
            )
            .unwrap_err()
            .to_string(),
            "unprotected legacy transactions are disabled"
        );
    }

    #[test]
    fn rpc_matrix_exposes_no_drivechain_mutations() {
        assert_eq!(RPC_COMPATIBILITY_V1.drivechain_read_only.len(), 8);
        const {
            assert!(!RPC_COMPATIBILITY_V1.system_operations_public);
            assert!(!RPC_COMPATIBILITY_V1.canonicalization_public);
            assert!(!RPC_COMPATIBILITY_V1.bid_controls_public);
            assert!(!RPC_COMPATIBILITY_V1.operator_mutations_public);
            assert!(!PINNED_STOCK_ENFORCER_CAPABILITIES.bundle_details);
            assert!(PINNED_STOCK_ENFORCER_CAPABILITIES.bundle_broadcast);
            assert!(!PINNED_STOCK_ENFORCER_CAPABILITIES.bid_status_lookup);
        }
    }
}
