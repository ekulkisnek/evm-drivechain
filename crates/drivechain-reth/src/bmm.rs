//! Durable blind-merged-mining acceptance around the canonical Reth boundary.
//!
//! Candidate data is checksum-protected and registered with the controller
//! before a bid can leave this process. Parent commitments are accepted only
//! when they name the exact persisted candidate built on the committed parent
//! block's predecessor. Canonical Reth, sidecar, and controller changes reuse
//! [`CanonicalCoordinator`]'s recoverable Reth-first write-ahead protocol.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use drivechain_adapter::compare_cumulative_work;
use drivechain_controller::journal::{
    CandidateRecord, Journal, JournalStore, JournalStoreError, ParentRecord, Transition,
};
use drivechain_engine::{ExecutionPlan, WEI_PER_PARENT_ATOMIC_UNIT};
use drivechain_types::Hash32;
use drivechain_types::{
    CANDIDATE_EXECUTION_WITNESS_VERSION_V2, CandidateExecutionBoundary,
    CandidateExecutionWitnessV2, Cursor, DRIVECHAIN_METADATA_VERSION_V3, DrivechainMetadataV3,
    ParentEventBatch, PendingWithdrawalEntry, WithdrawalRequest, pending_withdrawals_root,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[cfg(test)]
use drivechain_controller::journal::HaltReason;

use crate::canonical_persistence::{
    CanonicalBlockRecord, CanonicalCoordinator, CanonicalDatabase, CanonicalHead,
    CanonicalMutation, CanonicalPersistenceError, CommitOutcome, LOCAL_METADATA_CAPABILITY,
    MetadataCompatibility, MetadataCompatibilityInput, metadata_compatibility,
};

pub const BMM_STORE_VERSION: u16 = 5;
pub const BMM_PROTOCOL_VERSION: u16 = 1;
pub const BMM_SIDECAR_VERSION: u16 = 2;
pub const BMM_METADATA_VERSION: u16 = DRIVECHAIN_METADATA_VERSION_V3;
pub const BMM_EXECUTION_WITNESS_VERSION: u16 = CANDIDATE_EXECUTION_WITNESS_VERSION_V2;
pub const BMM_SIDECHAIN_SLOT: u8 = 6;
pub const BMM_EVM_CHAIN_ID: u64 = 1_337;
pub const BMM_SAFE_PARENT_DEPTH: u32 = 6;
pub const BMM_FINALIZED_PARENT_DEPTH: u32 = 100;

const SNAPSHOT_DOMAIN: &[u8] = b"evmdc/bmm-store/v5\0";
const MAX_SIDECAR_BYTES: usize = 1_048_576;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BmmNetworkIdentity {
    pub protocol_version: u16,
    pub metadata_version: Option<u16>,
    pub execution_witness_version: u16,
    pub sidechain_slot: u8,
    pub evm_chain_id: u64,
    pub safe_parent_depth: u32,
    pub finalized_parent_depth: u32,
}

impl Default for BmmNetworkIdentity {
    fn default() -> Self {
        Self {
            protocol_version: BMM_PROTOCOL_VERSION,
            metadata_version: Some(BMM_METADATA_VERSION),
            execution_witness_version: BMM_EXECUTION_WITNESS_VERSION,
            sidechain_slot: BMM_SIDECHAIN_SLOT,
            evm_chain_id: BMM_EVM_CHAIN_ID,
            safe_parent_depth: BMM_SAFE_PARENT_DEPTH,
            finalized_parent_depth: BMM_FINALIZED_PARENT_DEPTH,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistedCandidate {
    /// Explicit network-format capability. This is separate from the BMM
    /// sidecar protocol version: metadata v3 is the only format capable of
    /// authenticating the persisted execution witness.
    pub metadata_version: u16,
    pub candidate: CandidateRecord,
    pub block: CanonicalBlockRecord,
    /// Complete deterministic execution input. Persisting only the compact
    /// system batch is insufficient to reconstruct settlement membership and
    /// exact escrow changes after restart.
    pub execution_plan: ExecutionPlan,
    /// Complete restart-stable post-system/pre-ordinary execution witness.
    /// Its root is committed through Drivechain metadata v3 in block
    /// `extraData`; mutable controller state is never consulted at rehydrate
    /// time.
    pub execution_witness: CandidateExecutionWitnessV2,
    /// Canonical full block bytes needed to rehydrate/re-execute this
    /// candidate after restart. The Reth integration owns the encoding.
    pub canonical_block_bytes: Vec<u8>,
    pub canonical_block_bytes_sha256: Hash32,
}

impl PersistedCandidate {
    pub fn validate(&self) -> Result<(), BmmError> {
        self.validate_for_identity(BmmNetworkIdentity::default())
    }

    pub fn validate_for_identity(&self, identity: BmmNetworkIdentity) -> Result<(), BmmError> {
        let sidecar = self
            .block
            .sidecar
            .as_ref()
            .ok_or(BmmError::InvalidCandidate)?;
        if identity.protocol_version != BMM_PROTOCOL_VERSION
            || identity.execution_witness_version != BMM_EXECUTION_WITNESS_VERSION
            || metadata_compatibility(MetadataCompatibilityInput {
                producer_capability: identity.metadata_version,
                importer_capability: Some(LOCAL_METADATA_CAPABILITY),
                candidate_version: Some(self.metadata_version),
                canonical_record_version: self.block.metadata_version,
                genesis: false,
            }) != MetadataCompatibility::AcceptCurrent
            || self.candidate.hash != self.block.head.hash
            || self.candidate.number != self.block.head.number
            || self.candidate.parent_evm_hash != self.block.parent_hash
                && self.candidate.number != 1
            || self.candidate.sidecar != *sidecar
            || self.candidate.parent_anchor != sidecar.parent_anchor
            || sidecar.protocol_version != BMM_SIDECAR_VERSION
            || self.execution_plan.batch.parent_hash != self.candidate.parent_anchor
            || self.execution_witness.sidechain_slot != BMM_SIDECHAIN_SLOT
            || self.execution_witness.parent_anchor_hash != self.candidate.parent_anchor
            || self
                .execution_plan
                .batch
                .root()
                .map_err(|_| BmmError::InvalidCandidate)?
                != sidecar.system_operations_root
            || self.canonical_block_bytes.is_empty()
            || Hash32::from(Sha256::digest(&self.canonical_block_bytes))
                != self.canonical_block_bytes_sha256
            || serde_json::to_vec(sidecar)?.len() > MAX_SIDECAR_BYTES
        {
            return Err(BmmError::InvalidCandidate);
        }
        self.execution_plan
            .validate()
            .map_err(|_| BmmError::InvalidCandidate)?;
        self.execution_witness
            .validate()
            .map_err(|_| BmmError::InvalidCandidate)?;
        let witness_root = self
            .execution_witness
            .root()
            .map_err(|_| BmmError::InvalidCandidate)?;
        let expected_drivechain_root = DrivechainMetadataV3 {
            slot: self.execution_witness.sidechain_slot,
            previous_parent_height: self.execution_witness.parent_anchor_height,
            previous_parent_hash: self.execution_witness.parent_anchor_hash,
            current_cursor: self.execution_witness.current_cursor,
            parent_events_root: self.execution_witness.parent_events_root,
            pending_withdrawals_root: sidecar.withdrawal_root,
            candidate_execution_witness_root: witness_root,
            active_m6id: sidecar.active_m6id,
        }
        .drivechain_root();
        if sidecar.drivechain_root != expected_drivechain_root {
            return Err(BmmError::InvalidCandidate);
        }
        if self.candidate.number == 1 && self.candidate.parent_evm_hash != [0; 32] {
            return Err(BmmError::InvalidCandidate);
        }
        Ok(())
    }

    pub fn validate_portal_requests(&self, requests: &[WithdrawalRequest]) -> Result<(), BmmError> {
        validate_portal_requests(self, requests)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BidRequest {
    pub candidate_hash: Hash32,
    pub side_height: u32,
    pub value_parent_atomic: u64,
    pub previous_side_hash: Hash32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", tag = "state", deny_unknown_fields)]
pub enum BidState {
    #[default]
    NotStarted,
    Submitting {
        request: BidRequest,
    },
    Submitted {
        request: BidRequest,
        parent_transaction_id: Hash32,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CandidateEntry {
    package: PersistedCandidate,
    controller_registered: bool,
    bid: BidState,
    accepted_parent_hashes: Vec<Hash32>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BmmSnapshot {
    version: u16,
    manifest_hash: String,
    identity: BmmNetworkIdentity,
    generation: u64,
    candidates: BTreeMap<String, CandidateEntry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BmmEnvelope {
    checksum: String,
    snapshot: BmmSnapshot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepareOutcome {
    Prepared,
    AlreadyPrepared,
    Recovered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParentPreflight {
    NoCommitment,
    MissingCandidate { candidate_hash: Hash32 },
    Ready { candidate_hash: Hash32 },
}

#[derive(Clone, Debug)]
pub enum ParentTreePlanV1 {
    NoCommitment,
    MissingCandidate { candidate_hash: Hash32 },
    Canonicalize(Box<ParentTreeCanonicalizePlanV1>),
}

#[derive(Clone, Debug)]
pub struct ParentTreeCanonicalizePlanV1 {
    pub parent_hash: Hash32,
    pub candidate_hash: Hash32,
    pub package: PersistedCandidate,
    pub mutation: CanonicalMutation,
    pub transitions: Vec<Transition>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BidIntentOutcome {
    Ready,
    AlreadySubmitted { parent_transaction_id: Hash32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParentAcceptance {
    NoCommitment,
    MissingCandidate { candidate_hash: Hash32 },
    Canonicalized(CommitOutcome),
}

#[derive(Debug, Error)]
pub enum BmmError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("controller store error: {0}")]
    Controller(#[from] JournalStoreError),
    #[error("canonical persistence error: {0}")]
    Canonical(#[from] CanonicalPersistenceError),
    #[error("BMM store version, manifest, or network identity mismatch")]
    Identity,
    #[error("BMM store checksum mismatch")]
    Checksum,
    #[error("candidate package is missing, malformed, or internally inconsistent")]
    InvalidCandidate,
    #[error("controller candidate or system batch differs from persisted candidate data")]
    ControllerMismatch,
    #[error("candidate package was not registered in the controller before parent preflight")]
    ControllerRegistrationMissing,
    #[error("candidate execution witness differs from the authenticated controller boundary")]
    ControllerWitnessMismatch,
    #[error("controller contains a partial or conflicting candidate registration")]
    ControllerRegistrationConflict,
    #[error("bid submission outcome is ambiguous; SAFE_HALT")]
    AmbiguousBidSubmission,
    #[error("BMM bid request is malformed")]
    InvalidBid,
    #[error("authenticated parent data is missing or discontinuous")]
    InvalidParent,
    #[error("parent cumulative work did not strictly increase")]
    NonIncreasingWork,
    #[error("commitment names a candidate built on a stale parent anchor")]
    StaleCommitment,
    #[error("replacement parent branch does not have strictly greater cumulative work")]
    InferiorParentBranch,
    #[error("replacement does not unwind the current canonical parent suffix")]
    InvalidReplacement,
    #[error("BMM candidate store arithmetic overflow")]
    Arithmetic,
    #[error("bid transport failed after the submission intent became durable: {0}")]
    BidTransport(String),
}

pub struct BmmStore {
    path: PathBuf,
    snapshot: BmmSnapshot,
}

impl BmmStore {
    pub fn open(
        path: impl AsRef<Path>,
        manifest_hash: &str,
        controller: &mut JournalStore,
    ) -> Result<(Self, Vec<Hash32>), BmmError> {
        let path = path.as_ref().to_path_buf();
        let mut store = if path.exists() {
            Self::read(path, manifest_hash)?
        } else {
            let store = Self {
                path,
                snapshot: BmmSnapshot {
                    version: BMM_STORE_VERSION,
                    manifest_hash: manifest_hash.to_owned(),
                    identity: BmmNetworkIdentity::default(),
                    generation: 0,
                    candidates: BTreeMap::new(),
                },
            };
            store.persist()?;
            store
        };
        let recovered = store.recover_candidate_registrations(controller)?;
        Ok((store, recovered))
    }

    pub fn identity(&self) -> BmmNetworkIdentity {
        self.snapshot.identity
    }

    pub fn candidate(&self, hash: Hash32) -> Option<&PersistedCandidate> {
        self.snapshot
            .candidates
            .get(&key(hash))
            .map(|entry| &entry.package)
    }

    pub fn candidates(&self) -> impl Iterator<Item = &PersistedCandidate> {
        self.snapshot
            .candidates
            .values()
            .map(|entry| &entry.package)
    }

    /// Persists a fully self-authenticating candidate package obtained from
    /// an untrusted peer without changing controller state. Registration is
    /// deliberately deferred until the package's parent anchor is the local
    /// canonical parent tip (which can occur only after a replacement unwind).
    pub fn ingest_candidate_package(
        &mut self,
        package: PersistedCandidate,
    ) -> Result<PrepareOutcome, BmmError> {
        package.validate_for_identity(self.snapshot.identity)?;
        let hash = package.candidate.hash;
        if let Some(existing) = self.snapshot.candidates.get(&key(hash)) {
            return if existing.package == package {
                Ok(PrepareOutcome::AlreadyPrepared)
            } else {
                Err(BmmError::InvalidCandidate)
            };
        }
        self.snapshot.candidates.insert(
            key(hash),
            CandidateEntry {
                package,
                controller_registered: false,
                bid: BidState::NotStarted,
                accepted_parent_hashes: Vec::new(),
            },
        );
        self.bump_and_persist()?;
        Ok(PrepareOutcome::Prepared)
    }

    pub fn bid_state(&self, hash: Hash32) -> Option<&BidState> {
        self.snapshot
            .candidates
            .get(&key(hash))
            .map(|entry| &entry.bid)
    }

    /// Persists the complete candidate package first, then atomically
    /// registers its candidate and system batch in the controller, and only
    /// then marks it eligible for bidding.
    pub fn prepare_candidate(
        &mut self,
        controller: &mut JournalStore,
        package: PersistedCandidate,
    ) -> Result<PrepareOutcome, BmmError> {
        package.validate_for_identity(self.snapshot.identity)?;
        let hash = package.candidate.hash;
        if let Some(existing) = self.snapshot.candidates.get(&key(hash)) {
            if existing.package != package {
                return Err(BmmError::InvalidCandidate);
            }
            self.ensure_controller_registration(controller, hash)?;
            return Ok(PrepareOutcome::AlreadyPrepared);
        }
        if package.execution_witness
            != capture_candidate_execution_witness(controller, package.candidate.parent_anchor)?
        {
            return Err(BmmError::ControllerMismatch);
        }
        if package.candidate.sidecar.active_m6id
            != controller
                .journal()
                .core()
                .monetary
                .active_m6id()
                .map_err(|_| BmmError::ControllerMismatch)?
        {
            return Err(BmmError::ControllerMismatch);
        }

        self.snapshot.candidates.insert(
            key(hash),
            CandidateEntry {
                package,
                controller_registered: false,
                bid: BidState::NotStarted,
                accepted_parent_hashes: Vec::new(),
            },
        );
        self.bump_and_persist()?;
        test_pause_at("after_candidate_persist");

        self.ensure_controller_registration(controller, hash)?;
        Ok(PrepareOutcome::Prepared)
    }

    /// Writes an unambiguous submission intent before invoking the transport.
    /// If the transport returns an error or the process dies during the call,
    /// automatic retry is forbidden because the parent transaction may exist.
    pub fn submit_bid<E, F>(
        &mut self,
        controller: &mut JournalStore,
        request: BidRequest,
        submit: F,
    ) -> Result<Hash32, BmmError>
    where
        E: std::fmt::Display,
        F: FnOnce(&BidRequest) -> Result<Hash32, E>,
    {
        match self.begin_bid(controller, request.clone())? {
            BidIntentOutcome::Ready => {}
            BidIntentOutcome::AlreadySubmitted {
                parent_transaction_id,
            } => return Ok(parent_transaction_id),
        }

        let parent_transaction_id =
            submit(&request).map_err(|error| BmmError::BidTransport(error.to_string()))?;
        self.complete_bid(request.candidate_hash, parent_transaction_id)?;
        Ok(parent_transaction_id)
    }

    /// Durably records an exact bid submission intent. This is separated from
    /// transport so an async stock-enforcer client cannot perform network I/O
    /// before the ambiguity guard reaches stable storage.
    pub fn begin_bid(
        &mut self,
        controller: &mut JournalStore,
        request: BidRequest,
    ) -> Result<BidIntentOutcome, BmmError> {
        self.ensure_controller_registration(controller, request.candidate_hash)?;
        let entry = self
            .snapshot
            .candidates
            .get(&key(request.candidate_hash))
            .ok_or(BmmError::InvalidCandidate)?;
        if request.side_height != u32::try_from(entry.package.candidate.number).unwrap_or(u32::MAX)
            || request.previous_side_hash != entry.package.candidate.parent_evm_hash
        {
            return Err(BmmError::InvalidBid);
        }
        match &entry.bid {
            BidState::NotStarted => {}
            BidState::Submitting { .. } => return Err(BmmError::AmbiguousBidSubmission),
            BidState::Submitted {
                request: submitted,
                parent_transaction_id,
            } => {
                if submitted != &request {
                    return Err(BmmError::InvalidBid);
                }
                return Ok(BidIntentOutcome::AlreadySubmitted {
                    parent_transaction_id: *parent_transaction_id,
                });
            }
        }
        let candidate = self
            .snapshot
            .candidates
            .get_mut(&key(request.candidate_hash))
            .expect("candidate was checked");
        candidate.bid = BidState::Submitting { request };
        self.bump_and_persist()?;
        test_pause_at("before_bid_transport");
        Ok(BidIntentOutcome::Ready)
    }

    /// Completes only the exact durable submission intent. A restart that
    /// observes `Submitting` must reconcile the parent wallet transaction
    /// externally; it must never call `begin_bid` again.
    pub fn complete_bid(
        &mut self,
        candidate_hash: Hash32,
        parent_transaction_id: Hash32,
    ) -> Result<(), BmmError> {
        let entry = self
            .snapshot
            .candidates
            .get_mut(&key(candidate_hash))
            .ok_or(BmmError::InvalidCandidate)?;
        let BidState::Submitting { request } = &entry.bid else {
            return Err(BmmError::AmbiguousBidSubmission);
        };
        if request.candidate_hash != candidate_hash {
            return Err(BmmError::InvalidBid);
        }
        entry.bid = BidState::Submitted {
            request: request.clone(),
            parent_transaction_id,
        };
        self.bump_and_persist()
    }

    /// Performs all non-mutating checks required before a live node rehydrates
    /// bytes or stages an executed block in Reth.
    pub fn preflight_parent(
        &self,
        controller: &JournalStore,
        parent: &ParentRecord,
    ) -> Result<ParentPreflight, BmmError> {
        self.validate_parent_extension(controller, parent)?;
        let Some(candidate_hash) = parent.bmm_commitment else {
            return Ok(ParentPreflight::NoCommitment);
        };
        let Some(entry) = self.snapshot.candidates.get(&key(candidate_hash)) else {
            return Ok(ParentPreflight::MissingCandidate { candidate_hash });
        };
        if !entry.controller_registered {
            return Err(BmmError::ControllerRegistrationMissing);
        }
        entry
            .package
            .validate_for_identity(self.snapshot.identity)?;
        if entry.package.candidate.parent_anchor != parent.previous_hash {
            return Err(BmmError::StaleCommitment);
        }
        Ok(ParentPreflight::Ready { candidate_hash })
    }

    /// Validates authenticated parent ancestry, binds a previously ingested
    /// package to the exact current controller witness, and durably registers
    /// its candidate/system batch before Reth rehydration begins. Registration
    /// is non-monetary and restart-idempotent; a later rehydration failure
    /// leaves no canonical import and is recovered from the exact pair.
    pub fn register_and_preflight_parent(
        &mut self,
        controller: &mut JournalStore,
        parent: &ParentRecord,
    ) -> Result<ParentPreflight, BmmError> {
        self.ensure_parent_candidate_registration(controller, parent)?;
        self.preflight_parent(controller, parent)
    }

    /// Connects authenticated parent evidence and imports only the exact
    /// persisted candidate named by its BMM commitment.
    pub fn accept_parent<D: CanonicalDatabase>(
        &mut self,
        canonical: &mut CanonicalCoordinator,
        database: &mut D,
        controller: &mut JournalStore,
        parent: ParentRecord,
    ) -> Result<ParentAcceptance, BmmError> {
        self.accept_parent_with_portal_requests(canonical, database, controller, parent, Vec::new())
    }

    pub fn accept_parent_with_portal_requests<D: CanonicalDatabase>(
        &mut self,
        canonical: &mut CanonicalCoordinator,
        database: &mut D,
        controller: &mut JournalStore,
        parent: ParentRecord,
        portal_requests: Vec<WithdrawalRequest>,
    ) -> Result<ParentAcceptance, BmmError> {
        self.ensure_parent_candidate_registration(controller, &parent)?;
        let preflight = self.preflight_parent(controller, &parent)?;
        let package = match preflight {
            ParentPreflight::Ready { candidate_hash } => {
                let package = self
                    .snapshot
                    .candidates
                    .get(&key(candidate_hash))
                    .expect("candidate was checked")
                    .package
                    .clone();
                package.validate_portal_requests(&portal_requests)?;
                Some(package)
            }
            _ if portal_requests.is_empty() => None,
            _ => return Err(BmmError::InvalidCandidate),
        };
        let newly_connected = connect_parent_if_needed(controller, &parent)?;
        if newly_connected {
            canonical.reconcile_controller(controller)?;
        }

        let candidate_hash = match preflight {
            ParentPreflight::NoCommitment => return Ok(ParentAcceptance::NoCommitment),
            ParentPreflight::MissingCandidate { candidate_hash } => {
                return Ok(ParentAcceptance::MissingCandidate { candidate_hash });
            }
            ParentPreflight::Ready { candidate_hash } => candidate_hash,
        };
        self.ensure_controller_registration(controller, candidate_hash)?;

        let block = package.expect("ready preflight has a package").block;
        let mut transitions = portal_requests
            .into_iter()
            .map(|request| Transition::RequestWithdrawal { request })
            .collect::<Vec<_>>();
        transitions.push(Transition::Canonicalize { candidate_hash });
        let outcome = canonical.commit(
            database,
            controller,
            CanonicalMutation::Import { block },
            transitions,
        )?;
        let entry = self
            .snapshot
            .candidates
            .get_mut(&key(candidate_hash))
            .expect("candidate remains present");
        if !entry.accepted_parent_hashes.contains(&parent.hash) {
            entry.accepted_parent_hashes.push(parent.hash);
            self.bump_and_persist()?;
        }
        Ok(ParentAcceptance::Canonicalized(outcome))
    }

    /// Prepares the exact project-owned portion of parent acceptance for the
    /// canonical-tree runtime. This persists authenticated parent evidence and
    /// candidate registration, but does not mutate Reth or canonicalize the
    /// controller. The returned mutation/transitions are the bytes bound into
    /// the tree crash marker.
    pub fn prepare_parent_tree_v1(
        &mut self,
        canonical: &mut CanonicalCoordinator,
        controller: &mut JournalStore,
        parent: ParentRecord,
        portal_requests: Vec<WithdrawalRequest>,
    ) -> Result<ParentTreePlanV1, BmmError> {
        self.ensure_parent_candidate_registration(controller, &parent)?;
        let preflight = self.preflight_parent(controller, &parent)?;
        let package = match preflight {
            ParentPreflight::Ready { candidate_hash } => {
                let package = self
                    .snapshot
                    .candidates
                    .get(&key(candidate_hash))
                    .expect("candidate was checked")
                    .package
                    .clone();
                package.validate_portal_requests(&portal_requests)?;
                Some(package)
            }
            _ if portal_requests.is_empty() => None,
            _ => return Err(BmmError::InvalidCandidate),
        };
        let newly_connected = connect_parent_if_needed(controller, &parent)?;
        if newly_connected {
            canonical.reconcile_controller(controller)?;
        }

        let candidate_hash = match preflight {
            ParentPreflight::NoCommitment => return Ok(ParentTreePlanV1::NoCommitment),
            ParentPreflight::MissingCandidate { candidate_hash } => {
                return Ok(ParentTreePlanV1::MissingCandidate { candidate_hash });
            }
            ParentPreflight::Ready { candidate_hash } => candidate_hash,
        };
        self.ensure_controller_registration(controller, candidate_hash)?;
        let package = package.expect("ready preflight has a package");
        let mut transitions = portal_requests
            .into_iter()
            .map(|request| Transition::RequestWithdrawal { request })
            .collect::<Vec<_>>();
        transitions.push(Transition::Canonicalize { candidate_hash });
        Ok(ParentTreePlanV1::Canonicalize(Box::new(
            ParentTreeCanonicalizePlanV1 {
                parent_hash: parent.hash,
                candidate_hash,
                mutation: CanonicalMutation::Import {
                    block: package.block.clone(),
                },
                package,
                transitions,
            },
        )))
    }

    /// Records BMM acceptance only after the tree marker has proven Reth,
    /// controller and sidecar convergence.
    pub fn finish_parent_tree_v1(
        &mut self,
        candidate_hash: Hash32,
        parent_hash: Hash32,
    ) -> Result<(), BmmError> {
        let entry = self
            .snapshot
            .candidates
            .get_mut(&key(candidate_hash))
            .ok_or(BmmError::InvalidCandidate)?;
        if !entry.accepted_parent_hashes.contains(&parent_hash) {
            entry.accepted_parent_hashes.push(parent_hash);
            self.bump_and_persist()?;
        }
        Ok(())
    }

    /// Atomically unwinds canonical EVM/Reth state, sidecars, and controller
    /// state while replacing the current parent suffix with a strictly
    /// greater-work authenticated branch.
    pub fn prepare_parent_replacement_tree_v1(
        &self,
        controller: &JournalStore,
        disconnects: &[(Hash32, Vec<u8>)],
        replacement: &[ParentRecord],
        unwind_target: CanonicalHead,
    ) -> Result<(CanonicalMutation, Vec<Transition>), BmmError> {
        if disconnects.is_empty() || replacement.is_empty() {
            return Err(BmmError::InvalidReplacement);
        }
        let parents = &controller.journal().core().parents;
        if disconnects.len() > parents.len() {
            return Err(BmmError::InvalidReplacement);
        }
        for ((hash, evidence), parent) in disconnects.iter().zip(parents.iter().rev()) {
            if evidence.is_empty() || *hash != parent.hash {
                return Err(BmmError::InvalidReplacement);
            }
        }
        let old_tip = parents.last().ok_or(BmmError::InvalidReplacement)?;
        let ancestor_index = parents
            .len()
            .checked_sub(disconnects.len())
            .ok_or(BmmError::InvalidReplacement)?;
        let ancestor = ancestor_index
            .checked_sub(1)
            .and_then(|index| parents.get(index));
        let expected_previous = ancestor.map_or_else(
            || {
                parents
                    .first()
                    .map_or([0; 32], |record| record.previous_hash)
            },
            |record| record.hash,
        );
        let expected_height = ancestor.map_or_else(
            || parents.first().map_or(0, |record| record.height),
            |record| record.height.saturating_add(1),
        );
        if replacement[0].previous_hash != expected_previous
            || replacement[0].height != expected_height
            || replacement.iter().any(|record| {
                record.raw_enforcer_response.is_empty()
                    || record.events.iter().enumerate().any(|(index, event)| {
                        event.cursor.parent_hash != record.hash
                            || event.cursor.parent_height != record.height
                            || event.cursor.event_index != u32::try_from(index).unwrap_or(u32::MAX)
                    })
            })
            || replacement.windows(2).any(|pair| {
                pair[1].previous_hash != pair[0].hash
                    || pair[1].height != pair[0].height.saturating_add(1)
                    || compare_cumulative_work(&pair[1].cumulative_work, &pair[0].cumulative_work)
                        != Ordering::Greater
            })
        {
            return Err(BmmError::InvalidReplacement);
        }
        if let Some(ancestor) = ancestor
            && compare_cumulative_work(&replacement[0].cumulative_work, &ancestor.cumulative_work)
                != Ordering::Greater
        {
            return Err(BmmError::NonIncreasingWork);
        }
        if compare_cumulative_work(
            &replacement
                .last()
                .expect("replacement is nonempty")
                .cumulative_work,
            &old_tip.cumulative_work,
        ) != Ordering::Greater
        {
            return Err(BmmError::InferiorParentBranch);
        }

        let mut transitions = disconnects
            .iter()
            .map(|(hash, evidence)| Transition::DisconnectParent {
                hash: *hash,
                raw_enforcer_response: evidence.clone(),
            })
            .collect::<Vec<_>>();
        let mut preview = controller.journal().clone();
        for transition in &transitions {
            preview
                .apply(transition.clone())
                .map_err(JournalStoreError::from)?;
        }
        let mut registered = BTreeSet::new();
        for record in replacement {
            if let Some(candidate_hash) = record.bmm_commitment
                && registered.insert(candidate_hash)
                && !preview.core().candidates.contains_key(&key(candidate_hash))
                && let Some(entry) = self.snapshot.candidates.get(&key(candidate_hash))
            {
                if entry.package.execution_witness
                    != capture_candidate_execution_witness_from_journal(
                        &preview,
                        entry.package.candidate.parent_anchor,
                    )?
                {
                    return Err(BmmError::ControllerMismatch);
                }
                let register = Transition::RegisterCandidate {
                    candidate: entry.package.candidate.clone(),
                };
                preview
                    .apply(register.clone())
                    .map_err(JournalStoreError::from)?;
                transitions.push(register);
                let batch = Transition::RecordSystemBatch {
                    candidate_hash,
                    batch: entry.package.execution_plan.batch.clone(),
                };
                preview
                    .apply(batch.clone())
                    .map_err(JournalStoreError::from)?;
                transitions.push(batch);
            }
            let connect = Transition::ConnectParent {
                record: record.clone(),
            };
            preview
                .apply(connect.clone())
                .map_err(JournalStoreError::from)?;
            transitions.push(connect);
        }

        Ok((
            CanonicalMutation::Unwind {
                target: unwind_target,
            },
            transitions,
        ))
    }

    pub fn replace_parent_branch<D: CanonicalDatabase>(
        &mut self,
        canonical: &mut CanonicalCoordinator,
        database: &mut D,
        controller: &mut JournalStore,
        disconnects: &[(Hash32, Vec<u8>)],
        replacement: &[ParentRecord],
        unwind_target: CanonicalHead,
    ) -> Result<CommitOutcome, BmmError> {
        let (mutation, transitions) = self.prepare_parent_replacement_tree_v1(
            controller,
            disconnects,
            replacement,
            unwind_target,
        )?;
        Ok(canonical.commit(database, controller, mutation, transitions)?)
    }

    fn validate_parent_extension(
        &self,
        controller: &JournalStore,
        parent: &ParentRecord,
    ) -> Result<(), BmmError> {
        if parent.raw_enforcer_response.is_empty() {
            return Err(BmmError::InvalidParent);
        }
        if controller
            .journal()
            .core()
            .parents
            .iter()
            .any(|known| known == parent)
        {
            return Ok(());
        }
        if controller
            .journal()
            .core()
            .parents
            .iter()
            .any(|known| known.hash == parent.hash)
        {
            return Err(BmmError::InvalidParent);
        }
        if let Some(tip) = controller.journal().core().parents.last() {
            if parent.previous_hash != tip.hash || parent.height != tip.height.saturating_add(1) {
                return Err(BmmError::InvalidParent);
            }
            if compare_cumulative_work(&parent.cumulative_work, &tip.cumulative_work)
                != Ordering::Greater
            {
                return Err(BmmError::NonIncreasingWork);
            }
        }
        Ok(())
    }

    fn ensure_parent_candidate_registration(
        &mut self,
        controller: &mut JournalStore,
        parent: &ParentRecord,
    ) -> Result<(), BmmError> {
        self.validate_parent_extension(controller, parent)?;
        let Some(candidate_hash) = parent.bmm_commitment else {
            return Ok(());
        };
        let Some(entry) = self.snapshot.candidates.get(&key(candidate_hash)) else {
            return Ok(());
        };
        if entry.controller_registered {
            return Ok(());
        }
        let controller_candidate = controller
            .journal()
            .core()
            .candidates
            .get(&key(candidate_hash));
        let controller_batch = controller
            .journal()
            .core()
            .system_batches
            .get(&key(candidate_hash));
        let exact_preview_registration = matches!(
            (controller_candidate, controller_batch),
            (Some(candidate), Some(batch))
                if *candidate == entry.package.candidate
                    && *batch == entry.package.execution_plan.batch
        );
        if !exact_preview_registration
            && entry.package.execution_witness
                != capture_candidate_execution_witness_from_journal(
                    controller.journal(),
                    entry.package.candidate.parent_anchor,
                )?
        {
            return Err(BmmError::ControllerWitnessMismatch);
        }
        self.ensure_controller_registration(controller, candidate_hash)
    }

    fn recover_candidate_registrations(
        &mut self,
        controller: &mut JournalStore,
    ) -> Result<Vec<Hash32>, BmmError> {
        let candidates = self
            .snapshot
            .candidates
            .values()
            .map(|entry| entry.package.candidate.hash)
            .collect::<Vec<_>>();
        let mut recovered = Vec::new();
        for hash in candidates {
            let entry = self
                .snapshot
                .candidates
                .get(&key(hash))
                .expect("candidate hash came from this snapshot");
            let controller_candidate = controller.journal().core().candidates.get(&key(hash));
            let controller_batch = controller.journal().core().system_batches.get(&key(hash));
            let exact_registration = matches!(
                (controller_candidate, controller_batch),
                (Some(candidate), Some(batch))
                    if *candidate == entry.package.candidate
                        && *batch == entry.package.execution_plan.batch
            );
            if entry.controller_registered {
                if !exact_registration {
                    return Err(BmmError::ControllerMismatch);
                }
                continue;
            }
            if exact_registration {
                self.ensure_controller_registration(controller, hash)?;
                recovered.push(hash);
                continue;
            }
            if controller_candidate.is_some() || controller_batch.is_some() {
                return Err(BmmError::ControllerMismatch);
            }
            let anchor_is_current = controller
                .journal()
                .core()
                .parents
                .last()
                .is_some_and(|parent| parent.hash == entry.package.candidate.parent_anchor);
            if anchor_is_current {
                if entry.package.execution_witness
                    != capture_candidate_execution_witness(
                        controller,
                        entry.package.candidate.parent_anchor,
                    )?
                {
                    return Err(BmmError::ControllerMismatch);
                }
                self.ensure_controller_registration(controller, hash)?;
                recovered.push(hash);
            }
        }
        Ok(recovered)
    }

    fn ensure_controller_registration(
        &mut self,
        controller: &mut JournalStore,
        hash: Hash32,
    ) -> Result<(), BmmError> {
        let package = self
            .snapshot
            .candidates
            .get(&key(hash))
            .ok_or(BmmError::InvalidCandidate)?
            .package
            .clone();
        package.validate()?;
        let controller_candidate = controller.journal().core().candidates.get(&key(hash));
        let controller_batch = controller.journal().core().system_batches.get(&key(hash));
        let anchor_is_current = controller
            .journal()
            .core()
            .parents
            .last()
            .is_some_and(|parent| parent.hash == package.candidate.parent_anchor);
        if anchor_is_current
            && package.candidate.sidecar.active_m6id
                != controller
                    .journal()
                    .core()
                    .monetary
                    .active_m6id()
                    .map_err(|_| BmmError::ControllerMismatch)?
        {
            return Err(BmmError::ControllerMismatch);
        }
        match (controller_candidate, controller_batch) {
            (Some(candidate), Some(batch))
                if *candidate == package.candidate && *batch == package.execution_plan.batch => {}
            (None, None) => controller.apply_batch(&[
                Transition::RegisterCandidate {
                    candidate: package.candidate,
                },
                Transition::RecordSystemBatch {
                    candidate_hash: hash,
                    batch: package.execution_plan.batch,
                },
            ])?,
            _ => return Err(BmmError::ControllerRegistrationConflict),
        }
        let entry = self
            .snapshot
            .candidates
            .get_mut(&key(hash))
            .expect("candidate remains present");
        if !entry.controller_registered {
            entry.controller_registered = true;
            self.bump_and_persist()?;
        }
        Ok(())
    }

    fn read(path: PathBuf, manifest_hash: &str) -> Result<Self, BmmError> {
        let mut bytes = Vec::new();
        File::open(&path)?.read_to_end(&mut bytes)?;
        let envelope: BmmEnvelope = serde_json::from_slice(&bytes)?;
        if envelope.snapshot.version != BMM_STORE_VERSION
            || envelope.snapshot.manifest_hash != manifest_hash
            || envelope.snapshot.identity != BmmNetworkIdentity::default()
        {
            return Err(BmmError::Identity);
        }
        let canonical = serde_json::to_vec(&envelope.snapshot)?;
        let checksum = snapshot_checksum(&canonical);
        if hex::encode(checksum) != envelope.checksum {
            return Err(BmmError::Checksum);
        }
        for entry in envelope.snapshot.candidates.values() {
            entry.package.validate()?;
        }
        Ok(Self {
            path,
            snapshot: envelope.snapshot,
        })
    }

    fn bump_and_persist(&mut self) -> Result<(), BmmError> {
        self.snapshot.generation = self
            .snapshot
            .generation
            .checked_add(1)
            .ok_or(BmmError::Arithmetic)?;
        self.persist()
    }

    fn persist(&self) -> Result<(), BmmError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let canonical = serde_json::to_vec(&self.snapshot)?;
        let envelope = BmmEnvelope {
            checksum: hex::encode(snapshot_checksum(&canonical)),
            snapshot: self.snapshot.clone(),
        };
        let bytes = serde_json::to_vec(&envelope)?;
        let temporary = self.path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            self.snapshot.generation
        ));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, &self.path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

/// Captures the only controller-derived candidate witness at the frozen
/// post-system/pre-ordinary boundary. The caller must build the block and call
/// `prepare_candidate` without mutating the controller in between; preparation
/// recaptures and compares this value before persisting the candidate.
pub fn capture_candidate_execution_witness(
    controller: &JournalStore,
    parent_anchor: Hash32,
) -> Result<CandidateExecutionWitnessV2, BmmError> {
    capture_candidate_execution_witness_from_journal(controller.journal(), parent_anchor)
}

fn capture_candidate_execution_witness_from_journal(
    journal: &Journal,
    parent_anchor: Hash32,
) -> Result<CandidateExecutionWitnessV2, BmmError> {
    let parents = &journal.core().parents;
    let parent_index = parents
        .len()
        .checked_sub(1)
        .ok_or(BmmError::InvalidParent)?;
    let parent = &parents[parent_index];
    if parent.hash != parent_anchor {
        return Err(BmmError::StaleCommitment);
    }
    let zero_cursor = Cursor {
        parent_height: 0,
        parent_hash: [0; 32],
        event_index: 0,
    };
    let previous_cursor = parents[..parent_index]
        .iter()
        .rev()
        .find_map(|record| record.events.last().map(|event| event.cursor))
        .unwrap_or(zero_cursor);
    let current_cursor = parent
        .events
        .last()
        .map_or(previous_cursor, |event| event.cursor);
    let parent_events_root = ParentEventBatch {
        slot: BMM_SIDECHAIN_SLOT,
        previous_cursor,
        current_cursor,
        events: parent.events.clone(),
    }
    .root()
    .map_err(|_| BmmError::InvalidParent)?;
    let pending_withdrawals = journal
        .pending_withdrawal_entries()
        .map_err(JournalStoreError::from)?;
    let witness = CandidateExecutionWitnessV2 {
        version: 2,
        boundary: CandidateExecutionBoundary::PostSystemPreOrdinary,
        sidechain_slot: BMM_SIDECHAIN_SLOT,
        parent_anchor_hash: parent.hash,
        parent_anchor_height: parent.height,
        parent_anchor_timestamp: parent.timestamp,
        current_cursor,
        parent_events_root,
        pending_withdrawals,
    };
    witness.validate().map_err(|_| BmmError::InvalidCandidate)?;
    Ok(witness)
}

fn connect_parent_if_needed(
    controller: &mut JournalStore,
    parent: &ParentRecord,
) -> Result<bool, BmmError> {
    if controller
        .journal()
        .core()
        .parents
        .iter()
        .any(|known| known == parent)
    {
        return Ok(false);
    }
    controller.apply(Transition::ConnectParent {
        record: parent.clone(),
    })?;
    Ok(true)
}

fn key(hash: Hash32) -> String {
    hex::encode(hash)
}

fn snapshot_checksum(canonical_snapshot: &[u8]) -> Hash32 {
    let mut hasher = Sha256::new();
    hasher.update(SNAPSHOT_DOMAIN);
    hasher.update(canonical_snapshot);
    hasher.finalize().into()
}

fn validate_portal_requests(
    package: &PersistedCandidate,
    requests: &[WithdrawalRequest],
) -> Result<(), BmmError> {
    if requests
        .windows(2)
        .any(|pair| pair[0].ordering_key() >= pair[1].ordering_key())
    {
        return Err(BmmError::InvalidCandidate);
    }
    let mut entries = package.execution_witness.pending_withdrawals.clone();
    for request in requests {
        let request_id = request.id().map_err(|_| BmmError::InvalidCandidate)?;
        let amount = u128::from(request.parent_atomic_amount)
            .checked_mul(u128::from(WEI_PER_PARENT_ATOMIC_UNIT))
            .ok_or(BmmError::Arithmetic)?;
        if amount == 0 {
            return Err(BmmError::InvalidCandidate);
        }
        let mut amount_wei = [0_u8; 32];
        amount_wei[16..].copy_from_slice(&amount.to_be_bytes());
        entries.push(PendingWithdrawalEntry {
            request_id,
            amount_wei,
        });
    }
    entries.sort_by_key(|entry| entry.request_id);
    let expected = pending_withdrawals_root(&entries).map_err(|_| BmmError::InvalidCandidate)?;
    let sidecar = package
        .block
        .sidecar
        .as_ref()
        .ok_or(BmmError::InvalidCandidate)?;
    if expected != sidecar.withdrawal_root {
        return Err(BmmError::InvalidCandidate);
    }
    Ok(())
}

#[cfg(any(test, feature = "process-harness"))]
fn test_pause_at(boundary: &str) {
    if std::env::var("EVMD_BMM_KILL_BOUNDARY").as_deref() != Ok(boundary) {
        return;
    }
    let marker =
        std::env::var("EVMD_BMM_KILL_MARKER").expect("kill-boundary worker requires a marker path");
    fs::write(marker, boundary).expect("write kill-boundary marker");
    loop {
        std::thread::park_timeout(std::time::Duration::from_secs(1));
    }
}

#[cfg(not(any(test, feature = "process-harness")))]
fn test_pause_at(_: &str) {}

#[cfg(test)]
mod tests {
    use std::{fmt, fs};

    use drivechain_engine::{SettlementMember, SettlementResolution};
    use drivechain_types::{
        BundleOutcome, DrivechainBlockSidecar, ParentEvent, SystemOperation, SystemOperationBatch,
    };

    use super::*;

    #[derive(Clone, Debug)]
    struct FakeDatabase {
        chain: Vec<CanonicalHead>,
    }

    #[derive(Debug)]
    struct FakeDatabaseError;

    impl fmt::Display for FakeDatabaseError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("fake database error")
        }
    }

    impl std::error::Error for FakeDatabaseError {}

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
                CanonicalMutation::Import { block } => self.chain.push(block.head.clone()),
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

    struct Fixture {
        directory: PathBuf,
        controller: JournalStore,
        canonical: CanonicalCoordinator,
        bmm: BmmStore,
        database: FakeDatabase,
        genesis: CanonicalHead,
        anchor: ParentRecord,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn work(value: u16) -> Hash32 {
        let mut work = [0_u8; 32];
        work[..2].copy_from_slice(&value.to_le_bytes());
        work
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
            raw_enforcer_response: vec![height as u8, cumulative_work as u8],
        }
    }

    fn package(
        block_hash: Hash32,
        parent_evm_hash: Hash32,
        number: u64,
        parent_anchor: Hash32,
        controller: &JournalStore,
    ) -> PersistedCandidate {
        let batch = SystemOperationBatch {
            parent_hash: parent_anchor,
            operations: Vec::new(),
        };
        let execution_witness =
            capture_candidate_execution_witness(controller, parent_anchor).unwrap();
        let withdrawal_root = execution_witness.pending_withdrawals_root().unwrap();
        let active_m6id = controller.journal().core().monetary.active_m6id().unwrap();
        let drivechain_root = DrivechainMetadataV3 {
            slot: BMM_SIDECHAIN_SLOT,
            previous_parent_height: execution_witness.parent_anchor_height,
            previous_parent_hash: execution_witness.parent_anchor_hash,
            current_cursor: execution_witness.current_cursor,
            parent_events_root: execution_witness.parent_events_root,
            pending_withdrawals_root: withdrawal_root,
            candidate_execution_witness_root: execution_witness.root().unwrap(),
            active_m6id,
        }
        .drivechain_root();
        let sidecar = DrivechainBlockSidecar {
            protocol_version: BMM_SIDECAR_VERSION,
            parent_anchor,
            drivechain_root,
            system_operations_root: batch.root().unwrap(),
            withdrawal_root,
            active_m6id,
        };
        let bytes = vec![0xf9, number as u8, block_hash[0]];
        PersistedCandidate {
            metadata_version: BMM_METADATA_VERSION,
            candidate: CandidateRecord {
                hash: block_hash,
                parent_evm_hash,
                number,
                parent_anchor,
                sidecar: sidecar.clone(),
            },
            block: CanonicalBlockRecord {
                metadata_version: Some(BMM_METADATA_VERSION),
                head: CanonicalHead {
                    hash: block_hash,
                    number,
                    state_root: [0x51; 32],
                    receipts_root: [0x52; 32],
                },
                parent_hash: if number == 1 {
                    [0x01; 32]
                } else {
                    parent_evm_hash
                },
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
            std::env::temp_dir().join(format!("evmdc-bmm-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let manifest = "manifest-bmm-v1";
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
        };
        let (canonical, recovery) = CanonicalCoordinator::open(
            directory.join("canonical.json"),
            manifest,
            &mut database,
            &mut controller,
        )
        .unwrap();
        assert_eq!(recovery, None);
        let (bmm, recovered) =
            BmmStore::open(directory.join("bmm.json"), manifest, &mut controller).unwrap();
        assert!(recovered.is_empty());
        Fixture {
            directory,
            controller,
            canonical,
            bmm,
            database,
            genesis,
            anchor,
        }
    }

    #[test]
    fn candidate_and_sidecar_are_durable_before_bid_transport() {
        let mut fixture = fixture("prebid");
        let package = package(
            [0x21; 32],
            [0; 32],
            1,
            fixture.anchor.hash,
            &fixture.controller,
        );
        fixture
            .bmm
            .prepare_candidate(&mut fixture.controller, package.clone())
            .unwrap();
        let bmm_path = fixture.directory.join("bmm.json");
        let request = BidRequest {
            candidate_hash: package.candidate.hash,
            side_height: 1,
            value_parent_atomic: 7,
            previous_side_hash: [0; 32],
        };
        let txid = fixture
            .bmm
            .submit_bid::<String, _>(&mut fixture.controller, request, |_| {
                let bytes = fs::read(&bmm_path).unwrap();
                let envelope: BmmEnvelope = serde_json::from_slice(&bytes).unwrap();
                let persisted = envelope
                    .snapshot
                    .candidates
                    .get(&key(package.candidate.hash))
                    .unwrap();
                assert_eq!(persisted.package, package);
                assert!(persisted.controller_registered);
                assert!(matches!(persisted.bid, BidState::Submitting { .. }));
                Ok([0x31; 32])
            })
            .unwrap();
        assert_eq!(txid, [0x31; 32]);
    }

    #[test]
    fn candidate_witness_rejects_canonical_execution_input_drift() {
        let mut fixture = fixture("witness-drift");
        let mut package = package(
            [0x28; 32],
            [0; 32],
            1,
            fixture.anchor.hash,
            &fixture.controller,
        );
        package.execution_witness.parent_events_root[0] ^= 1;
        assert!(matches!(
            fixture
                .bmm
                .prepare_candidate(&mut fixture.controller, package.clone()),
            Err(BmmError::InvalidCandidate)
        ));
        assert!(fixture.bmm.candidate(package.candidate.hash).is_none());
    }

    #[test]
    fn candidate_witness_ignores_local_persistence_history() {
        let mut fixture = fixture("witness-canonical-state-only");
        let before_generation = fixture.controller.generation();
        let before_commitment = fixture.controller.journal().commitment().unwrap();
        let before =
            capture_candidate_execution_witness(&fixture.controller, fixture.anchor.hash).unwrap();

        fixture
            .controller
            .apply(Transition::Halt {
                reason: HaltReason::MissingHistory,
            })
            .unwrap();
        fixture
            .controller
            .apply(Transition::Resume {
                cleared: HaltReason::MissingHistory,
            })
            .unwrap();

        assert!(fixture.controller.generation() > before_generation);
        assert_eq!(
            fixture.controller.journal().commitment().unwrap(),
            before_commitment
        );
        assert_eq!(
            capture_candidate_execution_witness(&fixture.controller, fixture.anchor.hash).unwrap(),
            before
        );
    }

    #[test]
    fn independent_verifier_ingests_then_registers_at_authenticated_anchor() {
        let producer = fixture("candidate-producer");
        let package = package(
            [0x2c; 32],
            [0; 32],
            1,
            producer.anchor.hash,
            &producer.controller,
        );
        let mut verifier = fixture("candidate-verifier");
        verifier
            .controller
            .apply(Transition::Halt {
                reason: HaltReason::MissingHistory,
            })
            .unwrap();
        verifier
            .controller
            .apply(Transition::Resume {
                cleared: HaltReason::MissingHistory,
            })
            .unwrap();

        assert_eq!(
            verifier
                .bmm
                .ingest_candidate_package(package.clone())
                .unwrap(),
            PrepareOutcome::Prepared
        );
        assert!(
            !verifier
                .controller
                .journal()
                .core()
                .candidates
                .contains_key(&key(package.candidate.hash))
        );

        let committed_parent = parent(
            [0x2d; 32],
            verifier.anchor.hash,
            2,
            2,
            Some(package.candidate.hash),
        );
        assert!(matches!(
            verifier.bmm.prepare_parent_tree_v1(
                &mut verifier.canonical,
                &mut verifier.controller,
                committed_parent,
                Vec::new(),
            ),
            Ok(ParentTreePlanV1::Canonicalize(_))
        ));
        assert!(
            verifier
                .controller
                .journal()
                .core()
                .candidates
                .contains_key(&key(package.candidate.hash))
        );
    }

    #[test]
    fn deferred_replacement_candidate_survives_restart_without_registration() {
        let mut producer = fixture("replacement-package-producer");
        producer
            .controller
            .apply(Transition::DisconnectParent {
                hash: producer.anchor.hash,
                raw_enforcer_response: vec![0xe1],
            })
            .unwrap();
        let alternative_anchor = parent([0x2e; 32], [0; 32], 1, 2, None);
        producer
            .controller
            .apply(Transition::ConnectParent {
                record: alternative_anchor.clone(),
            })
            .unwrap();
        let package = package(
            [0x2f; 32],
            [0; 32],
            1,
            alternative_anchor.hash,
            &producer.controller,
        );

        let mut verifier = fixture("replacement-package-verifier");
        verifier
            .bmm
            .ingest_candidate_package(package.clone())
            .unwrap();
        let (reopened, recovered) = BmmStore::open(
            verifier.directory.join("bmm.json"),
            "manifest-bmm-v1",
            &mut verifier.controller,
        )
        .unwrap();
        assert!(recovered.is_empty());
        assert_eq!(reopened.candidate(package.candidate.hash), Some(&package));
        assert!(
            !verifier
                .controller
                .journal()
                .core()
                .candidates
                .contains_key(&key(package.candidate.hash))
        );
    }

    #[test]
    fn crash_after_candidate_file_recovers_controller_registration() {
        let mut fixture = fixture("crash-prepare");
        let package = package(
            [0x22; 32],
            [0; 32],
            1,
            fixture.anchor.hash,
            &fixture.controller,
        );
        fixture.bmm.snapshot.candidates.insert(
            key(package.candidate.hash),
            CandidateEntry {
                package: package.clone(),
                controller_registered: false,
                bid: BidState::NotStarted,
                accepted_parent_hashes: Vec::new(),
            },
        );
        fixture.bmm.bump_and_persist().unwrap();

        let (bmm, recovered) = BmmStore::open(
            fixture.directory.join("bmm.json"),
            "manifest-bmm-v1",
            &mut fixture.controller,
        )
        .unwrap();
        assert_eq!(recovered, vec![package.candidate.hash]);
        assert_eq!(
            fixture
                .controller
                .journal()
                .core()
                .candidates
                .get(&key(package.candidate.hash)),
            Some(&package.candidate)
        );
        assert!(bmm.candidate(package.candidate.hash).is_some());
        fixture.bmm = bmm;
    }

    #[test]
    fn complete_settlement_execution_plan_survives_restart() {
        let mut fixture = fixture("plan-restart");
        let mut package = package(
            [0x2a; 32],
            [0; 32],
            1,
            fixture.anchor.hash,
            &fixture.controller,
        );
        let bundle_id = [0xb1; 32];
        let request_id = [0xb2; 32];
        let mut amount_wei = [0_u8; 32];
        amount_wei[31] = 10;
        package.execution_plan.batch.operations = vec![SystemOperation::SettleBundle {
            bundle_id,
            outcome: BundleOutcome::Succeeded,
        }];
        package.execution_plan.settlements = vec![SettlementResolution {
            bundle_id,
            outcome: BundleOutcome::Succeeded,
            members: vec![SettlementMember {
                request_id,
                amount_wei,
            }],
        }];
        let root = package.execution_plan.batch.root().unwrap();
        package.candidate.sidecar.system_operations_root = root;
        package
            .block
            .sidecar
            .as_mut()
            .unwrap()
            .system_operations_root = root;
        package.validate().unwrap();
        fixture
            .bmm
            .prepare_candidate(&mut fixture.controller, package.clone())
            .unwrap();

        let (reopened, recovered) = BmmStore::open(
            fixture.directory.join("bmm.json"),
            "manifest-bmm-v1",
            &mut fixture.controller,
        )
        .unwrap();
        assert!(recovered.is_empty());
        assert_eq!(
            reopened
                .candidate(package.candidate.hash)
                .unwrap()
                .execution_plan,
            package.execution_plan
        );
    }

    #[test]
    fn exact_commitment_imports_and_hash_mismatch_halts_without_reth_change() {
        let mut exact = fixture("commitment");
        let package = package([0x23; 32], [0; 32], 1, exact.anchor.hash, &exact.controller);
        exact
            .bmm
            .prepare_candidate(&mut exact.controller, package.clone())
            .unwrap();
        let committed = parent(
            [0x12; 32],
            exact.anchor.hash,
            2,
            2,
            Some(package.candidate.hash),
        );
        assert_eq!(
            exact
                .bmm
                .accept_parent(
                    &mut exact.canonical,
                    &mut exact.database,
                    &mut exact.controller,
                    committed,
                )
                .unwrap(),
            ParentAcceptance::Canonicalized(CommitOutcome::Applied)
        );
        assert_eq!(
            exact.canonical.canonical_head().hash,
            package.candidate.hash
        );

        let mut mismatch = fixture("hash-mismatch");
        let unknown = [0xee; 32];
        let parent = parent([0x13; 32], mismatch.anchor.hash, 2, 2, Some(unknown));
        assert_eq!(
            mismatch
                .bmm
                .accept_parent(
                    &mut mismatch.canonical,
                    &mut mismatch.database,
                    &mut mismatch.controller,
                    parent,
                )
                .unwrap(),
            ParentAcceptance::MissingCandidate {
                candidate_hash: unknown
            }
        );
        assert_eq!(mismatch.canonical.canonical_head(), &mismatch.genesis);
        assert_eq!(
            mismatch.controller.journal().core().halted,
            Some(
                drivechain_controller::journal::HaltReason::MissingCandidateData {
                    candidate_hash: unknown
                }
            )
        );
    }

    #[test]
    fn tree_parent_plan_defers_canonical_mutation_until_external_reth_commit() {
        let mut fixture = fixture("tree-parent-plan");
        let package = package(
            [0x2d; 32],
            [0; 32],
            1,
            fixture.anchor.hash,
            &fixture.controller,
        );
        fixture
            .bmm
            .prepare_candidate(&mut fixture.controller, package.clone())
            .unwrap();
        let committed = parent(
            [0x2e; 32],
            fixture.anchor.hash,
            2,
            2,
            Some(package.candidate.hash),
        );
        let plan = fixture
            .bmm
            .prepare_parent_tree_v1(
                &mut fixture.canonical,
                &mut fixture.controller,
                committed.clone(),
                Vec::new(),
            )
            .unwrap();
        assert_eq!(fixture.database.chain, vec![fixture.genesis.clone()]);
        assert_eq!(fixture.canonical.canonical_head(), &fixture.genesis);
        assert_eq!(fixture.controller.journal().core().canonical_evm_head, None);

        let ParentTreePlanV1::Canonicalize(plan) = plan else {
            panic!("exact commitment must create a tree canonicalization plan")
        };
        assert_eq!(plan.parent_hash, committed.hash);
        assert_eq!(plan.candidate_hash, package.candidate.hash);
        assert_eq!(plan.package, package);
        fixture
            .database
            .apply_canonical_mutation(&plan.mutation)
            .unwrap();
        fixture
            .canonical
            .commit_after_external_database(
                &fixture.database,
                &mut fixture.controller,
                plan.mutation,
                plan.transitions,
            )
            .unwrap();
        fixture
            .bmm
            .finish_parent_tree_v1(plan.candidate_hash, plan.parent_hash)
            .unwrap();
        assert_eq!(fixture.database.chain.len(), 2);
        assert_eq!(
            fixture.canonical.canonical_head().hash,
            package.candidate.hash
        );
        assert_eq!(
            fixture.controller.journal().core().canonical_evm_head,
            Some(package.candidate.hash)
        );
        assert!(
            fixture
                .bmm
                .snapshot
                .candidates
                .get(&key(package.candidate.hash))
                .unwrap()
                .accepted_parent_hashes
                .contains(&committed.hash)
        );
    }

    #[test]
    fn missing_and_stale_commitments_never_import() {
        let mut missing = fixture("missing");
        assert_eq!(
            missing
                .bmm
                .accept_parent(
                    &mut missing.canonical,
                    &mut missing.database,
                    &mut missing.controller,
                    parent([0x14; 32], missing.anchor.hash, 2, 2, None),
                )
                .unwrap(),
            ParentAcceptance::NoCommitment
        );
        assert_eq!(missing.canonical.canonical_head(), &missing.genesis);

        let mut stale = fixture("stale");
        let mut package = package([0x24; 32], [0; 32], 1, stale.anchor.hash, &stale.controller);
        package.candidate.parent_anchor = [0x99; 32];
        package.candidate.sidecar.parent_anchor = [0x99; 32];
        package.block.sidecar.as_mut().unwrap().parent_anchor = [0x99; 32];
        let result = stale.bmm.prepare_candidate(&mut stale.controller, package);
        assert!(matches!(result, Err(BmmError::InvalidCandidate)));
        assert_eq!(stale.canonical.canonical_head(), &stale.genesis);
    }

    #[test]
    fn greater_work_parent_replacement_atomically_unwinds_and_reapplies() {
        let mut fixture = fixture("replacement");
        let first = package(
            [0x25; 32],
            [0; 32],
            1,
            fixture.anchor.hash,
            &fixture.controller,
        );
        fixture
            .bmm
            .prepare_candidate(&mut fixture.controller, first.clone())
            .unwrap();
        let replacement_candidate = package(
            [0x26; 32],
            [0; 32],
            1,
            fixture.anchor.hash,
            &fixture.controller,
        );
        fixture
            .bmm
            .ingest_candidate_package(replacement_candidate.clone())
            .unwrap();
        let old_parent = parent(
            [0x16; 32],
            fixture.anchor.hash,
            2,
            2,
            Some(first.candidate.hash),
        );
        fixture
            .bmm
            .accept_parent(
                &mut fixture.canonical,
                &mut fixture.database,
                &mut fixture.controller,
                old_parent.clone(),
            )
            .unwrap();

        let replacement_parent = parent(
            [0x17; 32],
            fixture.anchor.hash,
            2,
            3,
            Some(replacement_candidate.candidate.hash),
        );
        let generation = fixture.controller.generation();
        let database_head = fixture.database.canonical_head().unwrap();
        let (planned_mutation, planned_transitions) = fixture
            .bmm
            .prepare_parent_replacement_tree_v1(
                &fixture.controller,
                &[(old_parent.hash, vec![0xdd])],
                std::slice::from_ref(&replacement_parent),
                fixture.genesis.clone(),
            )
            .unwrap();
        assert_eq!(
            planned_mutation,
            CanonicalMutation::Unwind {
                target: fixture.genesis.clone()
            }
        );
        assert_eq!(planned_transitions.len(), 4);
        assert_eq!(fixture.controller.generation(), generation);
        assert_eq!(fixture.database.canonical_head().unwrap(), database_head);
        assert_eq!(
            fixture
                .bmm
                .replace_parent_branch(
                    &mut fixture.canonical,
                    &mut fixture.database,
                    &mut fixture.controller,
                    &[(old_parent.hash, vec![0xdd])],
                    std::slice::from_ref(&replacement_parent),
                    fixture.genesis.clone(),
                )
                .unwrap(),
            CommitOutcome::Applied
        );
        assert_eq!(fixture.canonical.canonical_head(), &fixture.genesis);
        assert_eq!(
            fixture.controller.journal().core().parents.last(),
            Some(&replacement_parent)
        );
        assert_eq!(
            fixture
                .bmm
                .accept_parent(
                    &mut fixture.canonical,
                    &mut fixture.database,
                    &mut fixture.controller,
                    replacement_parent,
                )
                .unwrap(),
            ParentAcceptance::Canonicalized(CommitOutcome::Applied)
        );
        assert_eq!(
            fixture.canonical.canonical_head().hash,
            replacement_candidate.candidate.hash
        );
    }

    #[test]
    fn weaker_or_equal_parent_replacement_is_rejected_before_mutation() {
        let mut fixture = fixture("inferior");
        let candidate = package(
            [0x27; 32],
            [0; 32],
            1,
            fixture.anchor.hash,
            &fixture.controller,
        );
        fixture
            .bmm
            .prepare_candidate(&mut fixture.controller, candidate.clone())
            .unwrap();
        let old_parent = parent(
            [0x18; 32],
            fixture.anchor.hash,
            2,
            5,
            Some(candidate.candidate.hash),
        );
        fixture
            .bmm
            .accept_parent(
                &mut fixture.canonical,
                &mut fixture.database,
                &mut fixture.controller,
                old_parent.clone(),
            )
            .unwrap();
        let result = fixture.bmm.replace_parent_branch(
            &mut fixture.canonical,
            &mut fixture.database,
            &mut fixture.controller,
            &[(old_parent.hash, vec![0xdd])],
            &[parent([0x19; 32], fixture.anchor.hash, 2, 5, None)],
            fixture.genesis.clone(),
        );
        assert!(matches!(result, Err(BmmError::InferiorParentBranch)));
        assert_eq!(
            fixture.canonical.canonical_head().hash,
            candidate.candidate.hash
        );
    }

    #[test]
    fn frozen_network_identity_cannot_drift() {
        assert_eq!(
            BmmNetworkIdentity::default(),
            BmmNetworkIdentity {
                protocol_version: 1,
                metadata_version: Some(3),
                execution_witness_version: 2,
                sidechain_slot: 6,
                evm_chain_id: 1_337,
                safe_parent_depth: 6,
                finalized_parent_depth: 100,
            }
        );
    }

    #[test]
    fn metadata_v3_capability_and_active_m6_material_fail_closed() {
        let mut fixture = fixture("metadata-v3-gate");
        let package = package(
            [0xd1; 32],
            [0; 32],
            1,
            fixture.anchor.hash,
            &fixture.controller,
        );
        let before_generation = fixture.controller.generation();

        let mut legacy_candidate = package.clone();
        legacy_candidate.metadata_version = 1;
        legacy_candidate.block.metadata_version = Some(1);
        assert!(matches!(
            fixture
                .bmm
                .prepare_candidate(&mut fixture.controller, legacy_candidate),
            Err(BmmError::InvalidCandidate)
        ));

        let mut mixed_candidate = package.clone();
        mixed_candidate.block.metadata_version = Some(1);
        assert!(matches!(
            fixture
                .bmm
                .prepare_candidate(&mut fixture.controller, mixed_candidate),
            Err(BmmError::InvalidCandidate)
        ));

        let mut unknown_candidate = package.clone();
        unknown_candidate.metadata_version = 9;
        unknown_candidate.block.metadata_version = Some(9);
        assert!(matches!(
            fixture
                .bmm
                .prepare_candidate(&mut fixture.controller, unknown_candidate),
            Err(BmmError::InvalidCandidate)
        ));

        for metadata_version in [None, Some(1), Some(2), Some(9)] {
            let identity = BmmNetworkIdentity {
                metadata_version,
                ..BmmNetworkIdentity::default()
            };
            assert!(matches!(
                package.validate_for_identity(identity),
                Err(BmmError::InvalidCandidate)
            ));
        }
        let incompatible_witness = BmmNetworkIdentity {
            execution_witness_version: 1,
            ..BmmNetworkIdentity::default()
        };
        assert!(matches!(
            package.validate_for_identity(incompatible_witness),
            Err(BmmError::InvalidCandidate)
        ));

        let mut tampered = package.clone();
        tampered.execution_witness.parent_events_root[0] ^= 1;
        assert!(matches!(
            tampered.validate(),
            Err(BmmError::InvalidCandidate)
        ));

        let mut tampered_m6 = package.clone();
        tampered_m6.candidate.sidecar.active_m6id = Some([0x61; 32]);
        tampered_m6.block.sidecar.as_mut().unwrap().active_m6id = Some([0x61; 32]);
        assert!(matches!(
            tampered_m6.validate(),
            Err(BmmError::InvalidCandidate)
        ));

        // Even a self-consistent producer commitment cannot invent an M6ID:
        // controller registration binds it to authenticated monetary state.
        let mut invented_m6 = package.clone();
        let invented = Some([0x62; 32]);
        let invented_root = DrivechainMetadataV3 {
            slot: invented_m6.execution_witness.sidechain_slot,
            previous_parent_height: invented_m6.execution_witness.parent_anchor_height,
            previous_parent_hash: invented_m6.execution_witness.parent_anchor_hash,
            current_cursor: invented_m6.execution_witness.current_cursor,
            parent_events_root: invented_m6.execution_witness.parent_events_root,
            pending_withdrawals_root: invented_m6.candidate.sidecar.withdrawal_root,
            candidate_execution_witness_root: invented_m6.execution_witness.root().unwrap(),
            active_m6id: invented,
        }
        .drivechain_root();
        invented_m6.candidate.sidecar.active_m6id = invented;
        invented_m6.candidate.sidecar.drivechain_root = invented_root;
        invented_m6.block.sidecar = Some(invented_m6.candidate.sidecar.clone());
        assert!(invented_m6.validate().is_ok());
        assert!(matches!(
            fixture
                .bmm
                .prepare_candidate(&mut fixture.controller, invented_m6),
            Err(BmmError::ControllerMismatch)
        ));

        let mut json = serde_json::to_value(&package).unwrap();
        json.as_object_mut()
            .unwrap()
            .remove("execution_witness")
            .unwrap();
        assert!(serde_json::from_value::<PersistedCandidate>(json).is_err());

        assert_eq!(fixture.controller.generation(), before_generation);
        assert!(fixture.bmm.candidate(package.candidate.hash).is_none());
    }
}
