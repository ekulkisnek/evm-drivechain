//! Recoverable canonical commits across the Reth database and controller store.
//!
//! Reth and the controller journal are separate durable databases, so no honest
//! implementation can claim a single physical transaction across both. This
//! module uses a checksum-protected write-ahead intent and a fixed write order:
//! intent -> Reth -> controller -> completion. Recovery can therefore finish a
//! Reth-first torn commit, while the impossible controller-first state halts.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use drivechain_controller::journal::{JournalStore, JournalStoreError, Transition};
use drivechain_types::{DRIVECHAIN_METADATA_VERSION_V3, DrivechainBlockSidecar, Hash32};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const STORE_VERSION: u16 = 2;
const OPERATION_DOMAIN: &[u8] = b"evmdc/canonical-operation/v2\0";

/// The assembled node is a metadata-v3 producer and importer. Genesis is the
/// only record that may omit candidate/record metadata.
pub const LOCAL_METADATA_CAPABILITY: u16 = DRIVECHAIN_METADATA_VERSION_V3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataCompatibilityInput {
    pub producer_capability: Option<u16>,
    pub importer_capability: Option<u16>,
    pub candidate_version: Option<u16>,
    pub canonical_record_version: Option<u16>,
    pub genesis: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataCompatibility {
    AcceptGenesis,
    AcceptCurrent,
    RejectMissing,
    RejectLegacy,
    RejectUnknown,
    RejectMixed,
}

/// Frozen metadata-v3 compatibility matrix.
///
/// | producer | importer | candidate | record | outcome |
/// | --- | --- | --- | --- | --- |
/// | v3 | v3 | absent | absent genesis | accept |
/// | v3 | v3 | v3 | v3 | accept |
/// | any missing | any | any | any | reject missing |
/// | v1/v2 | same | same | same | reject legacy |
/// | any unknown | any | any | any | reject unknown |
/// | otherwise mixed | | | | reject mixed |
///
/// Root/checksum tampering is evaluated after this format gate and remains a
/// distinct fail-closed error.
pub fn metadata_compatibility(input: MetadataCompatibilityInput) -> MetadataCompatibility {
    let capabilities = [input.producer_capability, input.importer_capability];
    if capabilities.iter().any(Option::is_none) {
        return MetadataCompatibility::RejectMissing;
    }
    if capabilities
        .iter()
        .flatten()
        .any(|version| !matches!(*version, 1 | 2 | DRIVECHAIN_METADATA_VERSION_V3))
    {
        return MetadataCompatibility::RejectUnknown;
    }
    if input.genesis {
        if capabilities == [Some(DRIVECHAIN_METADATA_VERSION_V3); 2]
            && input.candidate_version.is_none()
            && input.canonical_record_version.is_none()
        {
            return MetadataCompatibility::AcceptGenesis;
        }
        return MetadataCompatibility::RejectMixed;
    }

    let versions = [
        input.producer_capability,
        input.importer_capability,
        input.candidate_version,
        input.canonical_record_version,
    ];
    if versions.iter().any(Option::is_none) {
        return MetadataCompatibility::RejectMissing;
    }
    if versions
        .iter()
        .flatten()
        .any(|version| !matches!(*version, 1 | 2 | DRIVECHAIN_METADATA_VERSION_V3))
    {
        return MetadataCompatibility::RejectUnknown;
    }
    if versions == [Some(DRIVECHAIN_METADATA_VERSION_V3); 4] {
        MetadataCompatibility::AcceptCurrent
    } else if versions == [Some(1); 4] || versions == [Some(2); 4] {
        MetadataCompatibility::RejectLegacy
    } else {
        MetadataCompatibility::RejectMixed
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CanonicalHead {
    pub hash: Hash32,
    pub number: u64,
    pub state_root: Hash32,
    pub receipts_root: Hash32,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CanonicalBlockRecord {
    /// Genesis has no Drivechain metadata. Every imported Drivechain block
    /// must explicitly declare metadata v3.
    pub metadata_version: Option<u16>,
    pub head: CanonicalHead,
    pub parent_hash: Hash32,
    pub sidecar: Option<DrivechainBlockSidecar>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CanonicalMutation {
    Import { block: CanonicalBlockRecord },
    Unwind { target: CanonicalHead },
}

impl CanonicalMutation {
    pub(crate) fn resulting_head(&self) -> &CanonicalHead {
        match self {
            Self::Import { block } => &block.head,
            Self::Unwind { target } => target,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ControllerBinding {
    pub generation: u64,
    pub commitment: Hash32,
    pub canonical_head: Option<Hash32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalCanonicalPreviewV1 {
    pub before: CanonicalHead,
    pub after: CanonicalHead,
    pub controller_before: ControllerBinding,
    pub controller_after: ControllerBinding,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum CommitPhase {
    Prepared,
    DatabaseCommitted,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CommitIntent {
    operation_id: Hash32,
    phase: CommitPhase,
    before: CanonicalHead,
    mutation: CanonicalMutation,
    controller_before: ControllerBinding,
    controller_after: ControllerBinding,
    transitions: Vec<Transition>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompletedCanonicalOperation {
    pub operation_id: Hash32,
    pub resulting_head: CanonicalHead,
    pub controller: ControllerBinding,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CanonicalSnapshot {
    version: u16,
    manifest_hash: String,
    generation: u64,
    canonical_blocks: Vec<CanonicalBlockRecord>,
    controller: ControllerBinding,
    pending: Option<CommitIntent>,
    completed: Vec<CompletedCanonicalOperation>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CanonicalEnvelope {
    checksum: String,
    snapshot: CanonicalSnapshot,
}

/// Minimal Reth-facing boundary. The production implementation must make each
/// mutation one real provider transaction (or Reth's supported unwind commit)
/// and return only after its durable commit completes.
pub trait CanonicalDatabase {
    type Error: std::error::Error + Send + Sync + 'static;

    fn canonical_head(&self) -> Result<CanonicalHead, Self::Error>;
    fn apply_canonical_mutation(&mut self, mutation: &CanonicalMutation)
    -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitOutcome {
    Applied,
    AlreadyApplied,
    Recovered,
}

#[derive(Debug, Error)]
pub enum CanonicalPersistenceError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("controller store error: {0}")]
    Controller(#[from] JournalStoreError),
    #[error("canonical store version or manifest mismatch")]
    Identity,
    #[error("canonical store checksum mismatch")]
    Checksum,
    #[error("canonical mutation is malformed or does not extend/unwind the durable chain")]
    InvalidMutation,
    #[error("controller candidate, sidecar, generation, or canonical head disagrees")]
    ControllerMismatch,
    #[error("canonical database operation failed: {0}")]
    Database(String),
    #[error("database head differs from the write-ahead record; SAFE_HALT")]
    DatabaseMismatch,
    #[error("controller advanced before the database; SAFE_HALT")]
    ImpossibleCommitOrder,
    #[error("stale, missing, or conflicting canonical sidecar; SAFE_HALT")]
    StaleSidecar,
}

pub struct CanonicalCoordinator {
    path: PathBuf,
    snapshot: CanonicalSnapshot,
}

impl CanonicalCoordinator {
    /// Computes the exact canonical/controller bindings used by a subsequent
    /// Reth-tree transition without mutating any store. The crash marker and
    /// `commit_after_external_database` must be derived from this same frozen
    /// mutation and transition vector.
    pub fn preview_external_commit<D: CanonicalDatabase>(
        &mut self,
        database: &D,
        controller: &mut JournalStore,
        mutation: &CanonicalMutation,
        transitions: &[Transition],
    ) -> Result<ExternalCanonicalPreviewV1, CanonicalPersistenceError> {
        self.reconcile_controller(controller)?;
        self.verify_quiescent(database, controller)?;
        self.validate_mutation(mutation, controller)?;
        let controller_before = controller_binding(controller)?;
        let (generation, commitment) = controller.preview_batch(transitions)?;
        let mut preview = controller.journal().clone();
        for transition in transitions {
            preview
                .apply(transition.clone())
                .map_err(JournalStoreError::from)?;
        }
        let controller_after = ControllerBinding {
            generation,
            commitment,
            canonical_head: preview.core().canonical_evm_head,
        };
        self.validate_controller_result(mutation, &controller_after)?;
        let after = match mutation {
            CanonicalMutation::Import { block } => block.head.clone(),
            CanonicalMutation::Unwind { target } => target.clone(),
        };
        Ok(ExternalCanonicalPreviewV1 {
            before: self.canonical_head().clone(),
            after,
            controller_before,
            controller_after,
        })
    }

    pub fn open<D: CanonicalDatabase>(
        path: impl AsRef<Path>,
        manifest_hash: &str,
        database: &mut D,
        controller: &mut JournalStore,
    ) -> Result<(Self, Option<CommitOutcome>), CanonicalPersistenceError> {
        let path = path.as_ref().to_path_buf();
        let mut coordinator = if path.exists() {
            Self::read(path, manifest_hash)?
        } else {
            let head = database
                .canonical_head()
                .map_err(|error| CanonicalPersistenceError::Database(error.to_string()))?;
            if head.number != 0 || controller.journal().core().canonical_evm_head.is_some() {
                return Err(CanonicalPersistenceError::StaleSidecar);
            }
            let snapshot = CanonicalSnapshot {
                version: STORE_VERSION,
                manifest_hash: manifest_hash.to_owned(),
                generation: 0,
                canonical_blocks: vec![CanonicalBlockRecord {
                    metadata_version: None,
                    head,
                    parent_hash: [0; 32],
                    sidecar: None,
                }],
                controller: controller_binding(controller)?,
                pending: None,
                completed: Vec::new(),
            };
            let coordinator = Self { path, snapshot };
            coordinator.persist()?;
            coordinator
        };
        let recovery = coordinator.recover(database, controller)?;
        Ok((coordinator, recovery))
    }

    pub fn canonical_head(&self) -> &CanonicalHead {
        &self
            .snapshot
            .canonical_blocks
            .last()
            .expect("canonical store always contains its initial head")
            .head
    }

    pub fn canonical_blocks(&self) -> &[CanonicalBlockRecord] {
        &self.snapshot.canonical_blocks
    }

    pub fn canonical_sidecar(&self, number: u64) -> Option<&DrivechainBlockSidecar> {
        self.snapshot
            .canonical_blocks
            .iter()
            .find(|block| block.head.number == number)
            .and_then(|block| block.sidecar.as_ref())
    }

    pub fn canonical_head_by_hash(&self, hash: Option<Hash32>) -> Option<&CanonicalHead> {
        match hash {
            Some(hash) => self
                .snapshot
                .canonical_blocks
                .iter()
                .find(|block| block.head.hash == hash)
                .map(|block| &block.head),
            None => self
                .snapshot
                .canonical_blocks
                .first()
                .filter(|block| block.head.number == 0)
                .map(|block| &block.head),
        }
    }

    pub fn commit<D: CanonicalDatabase>(
        &mut self,
        database: &mut D,
        controller: &mut JournalStore,
        mutation: CanonicalMutation,
        transitions: Vec<Transition>,
    ) -> Result<CommitOutcome, CanonicalPersistenceError> {
        self.reconcile_controller(controller)?;
        self.verify_quiescent(database, controller)?;
        let operation_id = operation_id(&mutation, &transitions)?;
        if self
            .snapshot
            .completed
            .last()
            .is_some_and(|completed| completed.operation_id == operation_id)
        {
            return Ok(CommitOutcome::AlreadyApplied);
        }
        let before = self.canonical_head().clone();
        self.validate_mutation(&mutation, controller)?;
        let controller_before = controller_binding(controller)?;
        let (generation, commitment) = controller.preview_batch(&transitions)?;
        let mut preview = controller.journal().clone();
        for transition in &transitions {
            preview
                .apply(transition.clone())
                .map_err(JournalStoreError::from)?;
        }
        let controller_after = ControllerBinding {
            generation,
            commitment,
            canonical_head: preview.core().canonical_evm_head,
        };
        self.validate_controller_result(&mutation, &controller_after)?;
        self.snapshot.pending = Some(CommitIntent {
            operation_id,
            phase: CommitPhase::Prepared,
            before,
            mutation,
            controller_before,
            controller_after,
            transitions,
        });
        self.bump_and_persist()?;
        test_pause_at("after_prepare");

        let intent = self
            .snapshot
            .pending
            .clone()
            .expect("pending intent was just persisted");
        database
            .apply_canonical_mutation(&intent.mutation)
            .map_err(|error| CanonicalPersistenceError::Database(error.to_string()))?;
        self.verify_database_after(database, &intent)?;
        test_pause_at("after_database_commit");

        self.snapshot
            .pending
            .as_mut()
            .expect("pending intent remains present")
            .phase = CommitPhase::DatabaseCommitted;
        self.bump_and_persist()?;
        test_pause_at("after_database_mark");

        controller.apply_batch(&intent.transitions)?;
        verify_controller_binding(controller, &intent.controller_after)?;
        test_pause_at("after_controller_commit");

        self.finish_intent(&intent)?;
        test_pause_at("after_complete");
        Ok(CommitOutcome::Applied)
    }

    /// Commits project-owned controller/sidecar state after Reth's canonical
    /// tree has already durably applied the mutation.
    ///
    /// The tree crash marker is the pre-Reth write-ahead intent. This method
    /// creates a second, project-local intent in `DatabaseCommitted` phase
    /// before touching the controller. Recovery therefore handles a crash on
    /// either side of the controller write without ever invoking a second Reth
    /// database mutation.
    pub fn commit_after_external_database<D: CanonicalDatabase>(
        &mut self,
        database: &D,
        controller: &mut JournalStore,
        mutation: CanonicalMutation,
        transitions: Vec<Transition>,
    ) -> Result<CommitOutcome, CanonicalPersistenceError> {
        self.reconcile_controller(controller)?;
        if self.snapshot.pending.is_some() {
            return Err(CanonicalPersistenceError::DatabaseMismatch);
        }
        verify_controller_binding(controller, &self.snapshot.controller)?;
        validate_chain(&self.snapshot.canonical_blocks)?;
        self.verify_sidecars(controller)?;

        let operation_id = operation_id(&mutation, &transitions)?;
        if self
            .snapshot
            .completed
            .last()
            .is_some_and(|completed| completed.operation_id == operation_id)
        {
            return Ok(CommitOutcome::AlreadyApplied);
        }
        let before = self.canonical_head().clone();
        self.validate_mutation(&mutation, controller)?;
        let controller_before = controller_binding(controller)?;
        let (generation, commitment) = controller.preview_batch(&transitions)?;
        let mut preview = controller.journal().clone();
        for transition in &transitions {
            preview
                .apply(transition.clone())
                .map_err(JournalStoreError::from)?;
        }
        let controller_after = ControllerBinding {
            generation,
            commitment,
            canonical_head: preview.core().canonical_evm_head,
        };
        self.validate_controller_result(&mutation, &controller_after)?;
        let intent = CommitIntent {
            operation_id,
            phase: CommitPhase::DatabaseCommitted,
            before,
            mutation,
            controller_before,
            controller_after,
            transitions,
        };
        self.verify_database_after(database, &intent)?;

        self.snapshot.pending = Some(intent.clone());
        self.bump_and_persist()?;
        test_pause_at("after_external_database_mark");

        controller.apply_batch(&intent.transitions)?;
        verify_controller_binding(controller, &intent.controller_after)?;
        test_pause_at("after_external_controller_commit");

        self.finish_intent(&intent)?;
        test_pause_at("after_external_complete");
        Ok(CommitOutcome::Applied)
    }

    pub fn recover<D: CanonicalDatabase>(
        &mut self,
        database: &mut D,
        controller: &mut JournalStore,
    ) -> Result<Option<CommitOutcome>, CanonicalPersistenceError> {
        let Some(intent) = self.snapshot.pending.clone() else {
            self.reconcile_controller(controller)?;
            self.verify_quiescent(database, controller)?;
            return Ok(None);
        };
        let database_head = database
            .canonical_head()
            .map_err(|error| CanonicalPersistenceError::Database(error.to_string()))?;
        let controller_now = controller_binding(controller)?;
        let database_before = database_head == intent.before;
        let database_after = database_head == *intent.mutation.resulting_head();
        let controller_before = controller_now == intent.controller_before;
        let controller_after = controller_now == intent.controller_after;

        match (
            database_before,
            database_after,
            controller_before,
            controller_after,
        ) {
            (true, false, true, false) if intent.phase == CommitPhase::Prepared => {
                self.snapshot.pending = None;
                self.bump_and_persist()?;
                self.verify_quiescent(database, controller)?;
                Ok(Some(CommitOutcome::Recovered))
            }
            (false, true, true, false) => {
                controller.apply_batch(&intent.transitions)?;
                verify_controller_binding(controller, &intent.controller_after)?;
                self.finish_intent(&intent)?;
                Ok(Some(CommitOutcome::Recovered))
            }
            (false, true, false, true) => {
                self.finish_intent(&intent)?;
                Ok(Some(CommitOutcome::Recovered))
            }
            (true, false, false, true) => Err(CanonicalPersistenceError::ImpossibleCommitOrder),
            _ => Err(CanonicalPersistenceError::DatabaseMismatch),
        }
    }

    /// Adopts authenticated non-canonical controller progress (new parent
    /// evidence, candidates, or batches) between EVM commits. A controller
    /// canonical-head change is never adopted here: it must pass through the
    /// Reth-first write-ahead protocol.
    pub fn reconcile_controller(
        &mut self,
        controller: &JournalStore,
    ) -> Result<bool, CanonicalPersistenceError> {
        if self.snapshot.pending.is_some() {
            return Err(CanonicalPersistenceError::DatabaseMismatch);
        }
        let current = controller_binding(controller)?;
        if current == self.snapshot.controller {
            return Ok(false);
        }
        let expected_head = self
            .snapshot
            .canonical_blocks
            .last()
            .and_then(|block| block.sidecar.as_ref().map(|_| block.head.hash));
        if current.canonical_head != expected_head {
            return Err(CanonicalPersistenceError::ImpossibleCommitOrder);
        }
        self.verify_sidecars(controller)?;
        self.snapshot.controller = current;
        self.bump_and_persist()?;
        Ok(true)
    }

    fn read(path: PathBuf, manifest_hash: &str) -> Result<Self, CanonicalPersistenceError> {
        let mut bytes = Vec::new();
        File::open(&path)?.read_to_end(&mut bytes)?;
        let envelope: CanonicalEnvelope = serde_json::from_slice(&bytes)?;
        if envelope.snapshot.version != STORE_VERSION
            || envelope.snapshot.manifest_hash != manifest_hash
            || envelope.snapshot.canonical_blocks.is_empty()
        {
            return Err(CanonicalPersistenceError::Identity);
        }
        let canonical = serde_json::to_vec(&envelope.snapshot)?;
        if hex::encode(Sha256::digest(canonical)) != envelope.checksum {
            return Err(CanonicalPersistenceError::Checksum);
        }
        validate_chain(&envelope.snapshot.canonical_blocks)?;
        Ok(Self {
            path,
            snapshot: envelope.snapshot,
        })
    }

    fn validate_mutation(
        &self,
        mutation: &CanonicalMutation,
        controller: &JournalStore,
    ) -> Result<(), CanonicalPersistenceError> {
        let before = self.canonical_head();
        match mutation {
            CanonicalMutation::Import { block } => {
                if metadata_compatibility(MetadataCompatibilityInput {
                    producer_capability: Some(LOCAL_METADATA_CAPABILITY),
                    importer_capability: Some(LOCAL_METADATA_CAPABILITY),
                    candidate_version: block.metadata_version,
                    canonical_record_version: block.metadata_version,
                    genesis: false,
                }) != MetadataCompatibility::AcceptCurrent
                    || block.sidecar.is_none()
                    || block.head.number != before.number.saturating_add(1)
                    || block.parent_hash != before.hash
                    || self
                        .snapshot
                        .canonical_blocks
                        .iter()
                        .any(|known| known.head.hash == block.head.hash)
                {
                    return Err(CanonicalPersistenceError::InvalidMutation);
                }
                let key = hex::encode(block.head.hash);
                let candidate = controller
                    .journal()
                    .core()
                    .candidates
                    .get(&key)
                    .ok_or(CanonicalPersistenceError::ControllerMismatch)?;
                if candidate.hash != block.head.hash
                    || candidate.parent_evm_hash
                        != controller
                            .journal()
                            .core()
                            .canonical_evm_head
                            .unwrap_or([0; 32])
                    || candidate.number != block.head.number
                    || Some(&candidate.sidecar) != block.sidecar.as_ref()
                {
                    return Err(CanonicalPersistenceError::StaleSidecar);
                }
            }
            CanonicalMutation::Unwind { target } => {
                if target.number >= before.number
                    || !self
                        .snapshot
                        .canonical_blocks
                        .iter()
                        .any(|known| known.head == *target)
                {
                    return Err(CanonicalPersistenceError::InvalidMutation);
                }
            }
        }
        Ok(())
    }

    fn validate_controller_result(
        &self,
        mutation: &CanonicalMutation,
        after: &ControllerBinding,
    ) -> Result<(), CanonicalPersistenceError> {
        let expected = match mutation {
            CanonicalMutation::Import { block } => Some(block.head.hash),
            CanonicalMutation::Unwind { target } => self
                .snapshot
                .canonical_blocks
                .iter()
                .find(|block| block.head == *target)
                .and_then(|block| block.sidecar.as_ref().map(|_| block.head.hash)),
        };
        if after.canonical_head != expected {
            return Err(CanonicalPersistenceError::ControllerMismatch);
        }
        Ok(())
    }

    fn verify_quiescent<D: CanonicalDatabase>(
        &self,
        database: &D,
        controller: &JournalStore,
    ) -> Result<(), CanonicalPersistenceError> {
        if self.snapshot.pending.is_some() {
            return Err(CanonicalPersistenceError::DatabaseMismatch);
        }
        let database_head = database
            .canonical_head()
            .map_err(|error| CanonicalPersistenceError::Database(error.to_string()))?;
        if database_head != *self.canonical_head() {
            return Err(CanonicalPersistenceError::DatabaseMismatch);
        }
        verify_controller_binding(controller, &self.snapshot.controller)?;
        validate_chain(&self.snapshot.canonical_blocks)?;
        self.verify_sidecars(controller)?;
        Ok(())
    }

    fn verify_sidecars(&self, controller: &JournalStore) -> Result<(), CanonicalPersistenceError> {
        for (index, block) in self.snapshot.canonical_blocks.iter().enumerate() {
            let Some(sidecar) = &block.sidecar else {
                if index == 0 {
                    continue;
                }
                return Err(CanonicalPersistenceError::StaleSidecar);
            };
            let candidate = controller
                .journal()
                .core()
                .candidates
                .get(&hex::encode(block.head.hash))
                .ok_or(CanonicalPersistenceError::StaleSidecar)?;
            let expected_parent = index
                .checked_sub(1)
                .and_then(|previous| {
                    self.snapshot.canonical_blocks[previous]
                        .sidecar
                        .as_ref()
                        .map(|_| self.snapshot.canonical_blocks[previous].head.hash)
                })
                .unwrap_or([0; 32]);
            if candidate.hash != block.head.hash
                || candidate.number != block.head.number
                || candidate.parent_evm_hash != expected_parent
                || candidate.sidecar != *sidecar
            {
                return Err(CanonicalPersistenceError::StaleSidecar);
            }
        }
        Ok(())
    }

    fn verify_database_after<D: CanonicalDatabase>(
        &self,
        database: &D,
        intent: &CommitIntent,
    ) -> Result<(), CanonicalPersistenceError> {
        let head = database
            .canonical_head()
            .map_err(|error| CanonicalPersistenceError::Database(error.to_string()))?;
        if head != *intent.mutation.resulting_head() {
            return Err(CanonicalPersistenceError::DatabaseMismatch);
        }
        Ok(())
    }

    fn finish_intent(&mut self, intent: &CommitIntent) -> Result<(), CanonicalPersistenceError> {
        match &intent.mutation {
            CanonicalMutation::Import { block } => {
                self.snapshot.canonical_blocks.push(block.clone());
            }
            CanonicalMutation::Unwind { target } => {
                let keep = self
                    .snapshot
                    .canonical_blocks
                    .iter()
                    .position(|block| block.head == *target)
                    .ok_or(CanonicalPersistenceError::InvalidMutation)?
                    + 1;
                self.snapshot.canonical_blocks.truncate(keep);
            }
        }
        self.snapshot.controller = intent.controller_after.clone();
        self.snapshot.completed.push(CompletedCanonicalOperation {
            operation_id: intent.operation_id,
            resulting_head: intent.mutation.resulting_head().clone(),
            controller: intent.controller_after.clone(),
        });
        self.snapshot.pending = None;
        self.bump_and_persist()
    }

    fn bump_and_persist(&mut self) -> Result<(), CanonicalPersistenceError> {
        self.snapshot.generation = self
            .snapshot
            .generation
            .checked_add(1)
            .ok_or(CanonicalPersistenceError::InvalidMutation)?;
        self.persist()
    }

    fn persist(&self) -> Result<(), CanonicalPersistenceError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let canonical = serde_json::to_vec(&self.snapshot)?;
        let envelope = CanonicalEnvelope {
            checksum: hex::encode(Sha256::digest(canonical)),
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

fn controller_binding(
    controller: &JournalStore,
) -> Result<ControllerBinding, CanonicalPersistenceError> {
    Ok(ControllerBinding {
        generation: controller.generation(),
        commitment: controller
            .journal()
            .commitment()
            .map_err(JournalStoreError::from)?,
        canonical_head: controller.journal().core().canonical_evm_head,
    })
}

fn verify_controller_binding(
    controller: &JournalStore,
    expected: &ControllerBinding,
) -> Result<(), CanonicalPersistenceError> {
    if controller_binding(controller)? != *expected {
        return Err(CanonicalPersistenceError::ControllerMismatch);
    }
    Ok(())
}

fn operation_id(
    mutation: &CanonicalMutation,
    transitions: &[Transition],
) -> Result<Hash32, CanonicalPersistenceError> {
    let bytes = serde_json::to_vec(&(mutation, transitions))?;
    let mut hasher = Sha256::new();
    hasher.update(OPERATION_DOMAIN);
    hasher.update(bytes);
    Ok(hasher.finalize().into())
}

fn validate_chain(blocks: &[CanonicalBlockRecord]) -> Result<(), CanonicalPersistenceError> {
    if blocks.is_empty()
        || metadata_compatibility(MetadataCompatibilityInput {
            producer_capability: Some(LOCAL_METADATA_CAPABILITY),
            importer_capability: Some(LOCAL_METADATA_CAPABILITY),
            candidate_version: None,
            canonical_record_version: blocks[0].metadata_version,
            genesis: true,
        }) != MetadataCompatibility::AcceptGenesis
        || blocks.windows(2).any(|pair| {
            pair[1].head.number != pair[0].head.number.saturating_add(1)
                || pair[1].parent_hash != pair[0].head.hash
                || metadata_compatibility(MetadataCompatibilityInput {
                    producer_capability: Some(LOCAL_METADATA_CAPABILITY),
                    importer_capability: Some(LOCAL_METADATA_CAPABILITY),
                    candidate_version: pair[1].metadata_version,
                    canonical_record_version: pair[1].metadata_version,
                    genesis: false,
                }) != MetadataCompatibility::AcceptCurrent
                || pair[1].sidecar.is_none()
        })
    {
        return Err(CanonicalPersistenceError::StaleSidecar);
    }
    Ok(())
}

#[cfg(any(test, feature = "process-harness"))]
fn test_pause_at(boundary: &str) {
    if std::env::var("EVMD_CANONICAL_KILL_BOUNDARY").as_deref() != Ok(boundary) {
        return;
    }
    let marker = std::env::var("EVMD_CANONICAL_KILL_MARKER")
        .expect("kill-boundary worker requires a marker path");
    fs::write(marker, boundary).expect("write kill-boundary marker");
    loop {
        std::thread::park_timeout(std::time::Duration::from_secs(1));
    }
}

#[cfg(not(any(test, feature = "process-harness")))]
fn test_pause_at(_: &str) {}

#[cfg(test)]
mod tests {
    use std::{fmt, path::PathBuf};

    #[cfg(unix)]
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    use drivechain_controller::journal::{CandidateRecord, ParentRecord, Transition};
    use drivechain_types::SystemOperationBatch;

    use super::*;

    #[test]
    fn metadata_compatibility_matrix_is_frozen() {
        let case = |producer, importer, candidate, record, genesis| {
            metadata_compatibility(MetadataCompatibilityInput {
                producer_capability: producer,
                importer_capability: importer,
                candidate_version: candidate,
                canonical_record_version: record,
                genesis,
            })
        };
        assert_eq!(
            case(Some(3), Some(3), None, None, true),
            MetadataCompatibility::AcceptGenesis
        );
        assert_eq!(
            case(Some(3), Some(3), Some(3), Some(3), false),
            MetadataCompatibility::AcceptCurrent
        );
        assert_eq!(
            case(None, Some(3), Some(3), Some(3), false),
            MetadataCompatibility::RejectMissing
        );
        assert_eq!(
            case(Some(3), None, Some(3), Some(3), false),
            MetadataCompatibility::RejectMissing
        );
        assert_eq!(
            case(Some(3), Some(3), None, Some(3), false),
            MetadataCompatibility::RejectMissing
        );
        assert_eq!(
            case(Some(1), Some(1), Some(1), Some(1), false),
            MetadataCompatibility::RejectLegacy
        );
        assert_eq!(
            case(Some(2), Some(2), Some(2), Some(2), false),
            MetadataCompatibility::RejectLegacy
        );
        assert_eq!(
            case(Some(9), Some(9), Some(9), Some(9), false),
            MetadataCompatibility::RejectUnknown
        );
        assert_eq!(
            case(Some(3), Some(1), Some(3), Some(3), false),
            MetadataCompatibility::RejectMixed
        );
        assert_eq!(
            case(Some(3), Some(3), Some(1), Some(3), false),
            MetadataCompatibility::RejectMixed
        );
        assert_eq!(
            case(Some(3), Some(3), Some(3), Some(3), true),
            MetadataCompatibility::RejectMixed
        );
    }

    #[derive(Clone, Debug)]
    struct FakeDatabase {
        chain: Vec<CanonicalHead>,
        fail_after_apply: bool,
    }

    #[derive(Debug)]
    struct FakeDatabaseError;

    impl fmt::Display for FakeDatabaseError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("injected database failure")
        }
    }

    impl std::error::Error for FakeDatabaseError {}

    impl CanonicalDatabase for FakeDatabase {
        type Error = FakeDatabaseError;

        fn canonical_head(&self) -> Result<CanonicalHead, Self::Error> {
            Ok(self.chain.last().unwrap().clone())
        }

        fn apply_canonical_mutation(
            &mut self,
            mutation: &CanonicalMutation,
        ) -> Result<(), Self::Error> {
            match mutation {
                CanonicalMutation::Import { block } => self.chain.push(block.head.clone()),
                CanonicalMutation::Unwind { target } => {
                    let keep = self.chain.iter().position(|head| head == target).unwrap() + 1;
                    self.chain.truncate(keep);
                }
            }
            if self.fail_after_apply {
                self.fail_after_apply = false;
                return Err(FakeDatabaseError);
            }
            Ok(())
        }
    }

    #[derive(Clone, Debug)]
    struct FileDatabase {
        path: PathBuf,
    }

    impl FileDatabase {
        fn create(path: PathBuf, head: &CanonicalHead) -> Self {
            fs::write(&path, serde_json::to_vec(head).unwrap()).unwrap();
            File::open(&path).unwrap().sync_all().unwrap();
            File::open(path.parent().unwrap())
                .unwrap()
                .sync_all()
                .unwrap();
            Self { path }
        }
    }

    impl CanonicalDatabase for FileDatabase {
        type Error = FakeDatabaseError;

        fn canonical_head(&self) -> Result<CanonicalHead, Self::Error> {
            Ok(serde_json::from_slice(&fs::read(&self.path).unwrap()).unwrap())
        }

        fn apply_canonical_mutation(
            &mut self,
            mutation: &CanonicalMutation,
        ) -> Result<(), Self::Error> {
            let head = mutation.resulting_head();
            let temporary = self.path.with_extension("tmp");
            fs::write(&temporary, serde_json::to_vec(head).unwrap()).unwrap();
            File::open(&temporary).unwrap().sync_all().unwrap();
            fs::rename(temporary, &self.path).unwrap();
            File::open(self.path.parent().unwrap())
                .unwrap()
                .sync_all()
                .unwrap();
            Ok(())
        }
    }

    struct Fixture {
        directory: PathBuf,
        canonical_path: PathBuf,
        controller: JournalStore,
        database: FakeDatabase,
        genesis: CanonicalHead,
        parent_anchor: Hash32,
        bmm_parent: Hash32,
        block: CanonicalBlockRecord,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    fn temporary_directory(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "evmdc-canonical-{label}-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        path
    }

    fn parent(
        hash: Hash32,
        previous_hash: Hash32,
        height: u32,
        commitment: Option<Hash32>,
    ) -> ParentRecord {
        ParentRecord {
            hash,
            previous_hash,
            height,
            timestamp: 1_750_000_000 + u64::from(height),
            cumulative_work: [height as u8; 32],
            bmm_commitment: commitment,
            events: Vec::new(),
            ctip_after: None,
            raw_enforcer_response: vec![height as u8],
        }
    }

    fn fixture(label: &str, block_hash: Hash32) -> Fixture {
        let directory = temporary_directory(label);
        let controller_path = directory.join("controller.json");
        let canonical_path = directory.join("canonical.json");
        let mut controller = JournalStore::open(&controller_path, "manifest-v1", 6).unwrap();
        let parent_anchor = [0x11; 32];
        let bmm_parent = [0x12; 32];
        controller
            .apply(Transition::ConnectParent {
                record: parent(parent_anchor, [0; 32], 1, None),
            })
            .unwrap();
        let batch = SystemOperationBatch {
            parent_hash: parent_anchor,
            operations: Vec::new(),
        };
        let sidecar = DrivechainBlockSidecar {
            protocol_version: 2,
            parent_anchor,
            drivechain_root: [0x21; 32],
            system_operations_root: batch.root().unwrap(),
            withdrawal_root: [0x22; 32],
            active_m6id: None,
        };
        let candidate = CandidateRecord {
            hash: block_hash,
            parent_evm_hash: [0; 32],
            number: 1,
            parent_anchor,
            sidecar: sidecar.clone(),
        };
        controller
            .apply(Transition::RegisterCandidate {
                candidate: candidate.clone(),
            })
            .unwrap();
        controller
            .apply(Transition::RecordSystemBatch {
                candidate_hash: candidate.hash,
                batch,
            })
            .unwrap();
        controller
            .apply(Transition::ConnectParent {
                record: parent(bmm_parent, parent_anchor, 2, Some(block_hash)),
            })
            .unwrap();
        let genesis = CanonicalHead {
            hash: [0x01; 32],
            number: 0,
            state_root: [0x02; 32],
            receipts_root: [0x03; 32],
        };
        let block = CanonicalBlockRecord {
            metadata_version: Some(DRIVECHAIN_METADATA_VERSION_V3),
            head: CanonicalHead {
                hash: block_hash,
                number: 1,
                state_root: [0x31; 32],
                receipts_root: [0x32; 32],
            },
            parent_hash: genesis.hash,
            sidecar: Some(sidecar),
        };
        Fixture {
            directory,
            canonical_path,
            controller,
            database: FakeDatabase {
                chain: vec![genesis.clone()],
                fail_after_apply: false,
            },
            genesis,
            parent_anchor,
            bmm_parent,
            block,
        }
    }

    fn canonicalize(block: &CanonicalBlockRecord) -> Vec<Transition> {
        vec![Transition::Canonicalize {
            candidate_hash: block.head.hash,
        }]
    }

    #[test]
    fn external_preview_is_exact_and_side_effect_free() {
        let mut fixture = fixture("external-preview", [0x38; 32]);
        let (mut coordinator, recovery) = CanonicalCoordinator::open(
            &fixture.canonical_path,
            "manifest-v1",
            &mut fixture.database,
            &mut fixture.controller,
        )
        .unwrap();
        assert_eq!(recovery, None);
        let mutation = CanonicalMutation::Import {
            block: fixture.block.clone(),
        };
        let transitions = canonicalize(&fixture.block);
        let generation = fixture.controller.generation();
        let database_head = fixture.database.canonical_head().unwrap();
        let preview = coordinator
            .preview_external_commit(
                &fixture.database,
                &mut fixture.controller,
                &mutation,
                &transitions,
            )
            .unwrap();
        assert_eq!(preview.before, fixture.genesis);
        assert_eq!(preview.after, fixture.block.head);
        assert_eq!(preview.controller_before.generation, generation);
        assert_eq!(preview.controller_after.generation, generation + 1);
        assert_eq!(
            preview.controller_after.canonical_head,
            Some(fixture.block.head.hash)
        );
        assert_eq!(fixture.controller.generation(), generation);
        assert_eq!(fixture.database.canonical_head().unwrap(), database_head);
        assert_eq!(coordinator.canonical_head(), &fixture.genesis);
    }

    #[test]
    fn metadata_v3_is_required_before_canonical_mutation() {
        for metadata_version in [None, Some(1), Some(9)] {
            let mut fixture = fixture("metadata-v3-gate", [0x39; 32]);
            let (mut coordinator, recovery) = CanonicalCoordinator::open(
                &fixture.canonical_path,
                "manifest-v1",
                &mut fixture.database,
                &mut fixture.controller,
            )
            .unwrap();
            assert_eq!(recovery, None);
            let before_database = fixture.database.chain.clone();
            let before_generation = fixture.controller.generation();
            let mut block = fixture.block.clone();
            block.metadata_version = metadata_version;

            assert!(matches!(
                coordinator.commit(
                    &mut fixture.database,
                    &mut fixture.controller,
                    CanonicalMutation::Import {
                        block: block.clone(),
                    },
                    canonicalize(&block),
                ),
                Err(CanonicalPersistenceError::InvalidMutation)
            ));
            assert_eq!(fixture.database.chain, before_database);
            assert_eq!(fixture.controller.generation(), before_generation);
            assert_eq!(coordinator.canonical_head(), &fixture.genesis);
        }
    }

    #[test]
    fn externally_persisted_reth_commit_never_reapplies_database_mutation() {
        let mut fixture = fixture("external-reth-commit", [0x3a; 32]);
        let (mut coordinator, recovery) = CanonicalCoordinator::open(
            &fixture.canonical_path,
            "manifest-v1",
            &mut fixture.database,
            &mut fixture.controller,
        )
        .unwrap();
        assert_eq!(recovery, None);
        let mutation = CanonicalMutation::Import {
            block: fixture.block.clone(),
        };

        fixture
            .database
            .apply_canonical_mutation(&mutation)
            .unwrap();
        assert_eq!(fixture.database.chain.len(), 2);
        assert_eq!(
            coordinator
                .commit_after_external_database(
                    &fixture.database,
                    &mut fixture.controller,
                    mutation.clone(),
                    canonicalize(&fixture.block),
                )
                .unwrap(),
            CommitOutcome::Applied
        );
        assert_eq!(fixture.database.chain.len(), 2);
        assert_eq!(coordinator.canonical_head(), &fixture.block.head);
        assert_eq!(
            fixture.controller.journal().core().canonical_evm_head,
            Some(fixture.block.head.hash)
        );

        assert_eq!(
            coordinator
                .commit_after_external_database(
                    &fixture.database,
                    &mut fixture.controller,
                    mutation,
                    canonicalize(&fixture.block),
                )
                .unwrap(),
            CommitOutcome::AlreadyApplied
        );
        assert_eq!(fixture.database.chain.len(), 2);
    }

    #[test]
    fn external_commit_rejects_nonmatching_durable_database_before_project_mutation() {
        let mut fixture = fixture("external-reth-mismatch", [0x3b; 32]);
        let (mut coordinator, recovery) = CanonicalCoordinator::open(
            &fixture.canonical_path,
            "manifest-v1",
            &mut fixture.database,
            &mut fixture.controller,
        )
        .unwrap();
        assert_eq!(recovery, None);
        let generation = fixture.controller.generation();
        assert!(matches!(
            coordinator.commit_after_external_database(
                &fixture.database,
                &mut fixture.controller,
                CanonicalMutation::Import {
                    block: fixture.block.clone(),
                },
                canonicalize(&fixture.block),
            ),
            Err(CanonicalPersistenceError::DatabaseMismatch)
        ));
        assert_eq!(fixture.controller.generation(), generation);
        assert_eq!(coordinator.canonical_head(), &fixture.genesis);
    }

    fn second_block(
        controller: &mut JournalStore,
        parent_block: &CanonicalBlockRecord,
        parent_anchor: Hash32,
    ) -> (CanonicalBlockRecord, Hash32) {
        let block_hash = [0xa4; 32];
        let bmm_parent = [0xa5; 32];
        let batch = SystemOperationBatch {
            parent_hash: parent_anchor,
            operations: Vec::new(),
        };
        let sidecar = DrivechainBlockSidecar {
            protocol_version: 2,
            parent_anchor,
            drivechain_root: [0xa6; 32],
            system_operations_root: batch.root().unwrap(),
            withdrawal_root: [0xa7; 32],
            active_m6id: None,
        };
        controller
            .apply(Transition::RegisterCandidate {
                candidate: CandidateRecord {
                    hash: block_hash,
                    parent_evm_hash: parent_block.head.hash,
                    number: 2,
                    parent_anchor,
                    sidecar: sidecar.clone(),
                },
            })
            .unwrap();
        controller
            .apply(Transition::RecordSystemBatch {
                candidate_hash: block_hash,
                batch,
            })
            .unwrap();
        controller
            .apply(Transition::ConnectParent {
                record: parent(bmm_parent, parent_anchor, 3, Some(block_hash)),
            })
            .unwrap();
        (
            CanonicalBlockRecord {
                metadata_version: Some(DRIVECHAIN_METADATA_VERSION_V3),
                head: CanonicalHead {
                    hash: block_hash,
                    number: 2,
                    state_root: [0xa8; 32],
                    receipts_root: [0xa9; 32],
                },
                parent_hash: parent_block.head.hash,
                sidecar: Some(sidecar),
            },
            bmm_parent,
        )
    }

    #[test]
    fn import_restart_duplicate_unwind_and_competing_branch_are_exact() {
        let mut fixture = fixture("reorg", [0x41; 32]);
        let (mut coordinator, recovery) = CanonicalCoordinator::open(
            &fixture.canonical_path,
            "manifest-v1",
            &mut fixture.database,
            &mut fixture.controller,
        )
        .unwrap();
        assert_eq!(recovery, None);
        let mutation = CanonicalMutation::Import {
            block: fixture.block.clone(),
        };
        assert_eq!(
            coordinator
                .commit(
                    &mut fixture.database,
                    &mut fixture.controller,
                    mutation.clone(),
                    canonicalize(&fixture.block),
                )
                .unwrap(),
            CommitOutcome::Applied
        );
        assert_eq!(coordinator.canonical_head(), &fixture.block.head);
        assert_eq!(
            coordinator.canonical_sidecar(1),
            fixture.block.sidecar.as_ref()
        );
        assert_eq!(
            coordinator
                .commit(
                    &mut fixture.database,
                    &mut fixture.controller,
                    mutation,
                    canonicalize(&fixture.block),
                )
                .unwrap(),
            CommitOutcome::AlreadyApplied
        );
        drop(coordinator);
        let (mut coordinator, recovery) = CanonicalCoordinator::open(
            &fixture.canonical_path,
            "manifest-v1",
            &mut fixture.database,
            &mut fixture.controller,
        )
        .unwrap();
        assert_eq!(recovery, None);

        let replacement_hash = [0x42; 32];
        let replacement_batch = SystemOperationBatch {
            parent_hash: fixture.parent_anchor,
            operations: Vec::new(),
        };
        let replacement_sidecar = DrivechainBlockSidecar {
            protocol_version: 2,
            parent_anchor: fixture.parent_anchor,
            drivechain_root: [0x51; 32],
            system_operations_root: replacement_batch.root().unwrap(),
            withdrawal_root: [0x52; 32],
            active_m6id: None,
        };
        let replacement_candidate = CandidateRecord {
            hash: replacement_hash,
            parent_evm_hash: [0; 32],
            number: 1,
            parent_anchor: fixture.parent_anchor,
            sidecar: replacement_sidecar.clone(),
        };
        let replacement_parent = [0x13; 32];
        let unwind_transitions = vec![
            Transition::DisconnectParent {
                hash: fixture.bmm_parent,
                raw_enforcer_response: vec![0xdd],
            },
            Transition::RegisterCandidate {
                candidate: replacement_candidate.clone(),
            },
            Transition::RecordSystemBatch {
                candidate_hash: replacement_hash,
                batch: replacement_batch,
            },
            Transition::ConnectParent {
                record: parent(
                    replacement_parent,
                    fixture.parent_anchor,
                    2,
                    Some(replacement_hash),
                ),
            },
        ];
        assert_eq!(
            coordinator
                .commit(
                    &mut fixture.database,
                    &mut fixture.controller,
                    CanonicalMutation::Unwind {
                        target: fixture.genesis.clone(),
                    },
                    unwind_transitions,
                )
                .unwrap(),
            CommitOutcome::Applied
        );
        assert_eq!(fixture.database.chain.len(), 1);
        assert_eq!(
            fixture.controller.journal().supply().successful_withdrawals,
            0
        );

        let replacement_block = CanonicalBlockRecord {
            metadata_version: Some(DRIVECHAIN_METADATA_VERSION_V3),
            head: CanonicalHead {
                hash: replacement_hash,
                number: 1,
                state_root: [0x61; 32],
                receipts_root: [0x62; 32],
            },
            parent_hash: fixture.genesis.hash,
            sidecar: Some(replacement_sidecar),
        };
        assert_eq!(
            coordinator
                .commit(
                    &mut fixture.database,
                    &mut fixture.controller,
                    CanonicalMutation::Import {
                        block: replacement_block.clone(),
                    },
                    canonicalize(&replacement_block),
                )
                .unwrap(),
            CommitOutcome::Applied
        );
        assert_eq!(coordinator.canonical_head(), &replacement_block.head);
        assert_eq!(fixture.database.chain.last(), Some(&replacement_block.head));
    }

    #[test]
    fn deep_unwind_removes_every_descendant_and_rebuilds_controller_head() {
        let mut fixture = fixture("deep-unwind", [0xb1; 32]);
        let (mut coordinator, _) = CanonicalCoordinator::open(
            &fixture.canonical_path,
            "manifest-v1",
            &mut fixture.database,
            &mut fixture.controller,
        )
        .unwrap();
        coordinator
            .commit(
                &mut fixture.database,
                &mut fixture.controller,
                CanonicalMutation::Import {
                    block: fixture.block.clone(),
                },
                canonicalize(&fixture.block),
            )
            .unwrap();
        let (second, second_bmm_parent) =
            second_block(&mut fixture.controller, &fixture.block, fixture.bmm_parent);
        assert!(
            coordinator
                .reconcile_controller(&fixture.controller)
                .unwrap()
        );
        coordinator
            .commit(
                &mut fixture.database,
                &mut fixture.controller,
                CanonicalMutation::Import {
                    block: second.clone(),
                },
                canonicalize(&second),
            )
            .unwrap();
        assert_eq!(fixture.database.chain.len(), 3);
        assert_eq!(coordinator.canonical_head(), &second.head);
        coordinator
            .commit(
                &mut fixture.database,
                &mut fixture.controller,
                CanonicalMutation::Unwind {
                    target: fixture.genesis.clone(),
                },
                vec![
                    Transition::DisconnectParent {
                        hash: second_bmm_parent,
                        raw_enforcer_response: vec![0xde],
                    },
                    Transition::DisconnectParent {
                        hash: fixture.bmm_parent,
                        raw_enforcer_response: vec![0xdf],
                    },
                ],
            )
            .unwrap();
        assert_eq!(fixture.database.chain, vec![fixture.genesis.clone()]);
        assert_eq!(coordinator.canonical_head(), &fixture.genesis);
        assert_eq!(fixture.controller.journal().core().canonical_evm_head, None);
        assert!(coordinator.canonical_sidecar(1).is_none());
        assert!(coordinator.canonical_sidecar(2).is_none());
    }

    #[test]
    fn reth_first_torn_commit_recovers_and_controller_first_halts() {
        let mut torn = fixture("torn", [0x71; 32]);
        let (mut coordinator, _) = CanonicalCoordinator::open(
            &torn.canonical_path,
            "manifest-v1",
            &mut torn.database,
            &mut torn.controller,
        )
        .unwrap();
        torn.database.fail_after_apply = true;
        assert!(matches!(
            coordinator.commit(
                &mut torn.database,
                &mut torn.controller,
                CanonicalMutation::Import {
                    block: torn.block.clone(),
                },
                canonicalize(&torn.block),
            ),
            Err(CanonicalPersistenceError::Database(_))
        ));
        drop(coordinator);
        let (_, recovery) = CanonicalCoordinator::open(
            &torn.canonical_path,
            "manifest-v1",
            &mut torn.database,
            &mut torn.controller,
        )
        .unwrap();
        assert_eq!(recovery, Some(CommitOutcome::Recovered));
        assert_eq!(
            torn.controller.journal().core().canonical_evm_head,
            Some(torn.block.head.hash)
        );

        let mut impossible = fixture("impossible", [0x72; 32]);
        let (mut coordinator, _) = CanonicalCoordinator::open(
            &impossible.canonical_path,
            "manifest-v1",
            &mut impossible.database,
            &mut impossible.controller,
        )
        .unwrap();
        let transitions = canonicalize(&impossible.block);
        let controller_before = controller_binding(&impossible.controller).unwrap();
        let (generation, commitment) = impossible.controller.preview_batch(&transitions).unwrap();
        let mut preview = impossible.controller.journal().clone();
        preview.apply(transitions[0].clone()).unwrap();
        coordinator.snapshot.pending = Some(CommitIntent {
            operation_id: operation_id(
                &CanonicalMutation::Import {
                    block: impossible.block.clone(),
                },
                &transitions,
            )
            .unwrap(),
            phase: CommitPhase::Prepared,
            before: impossible.genesis.clone(),
            mutation: CanonicalMutation::Import {
                block: impossible.block.clone(),
            },
            controller_before,
            controller_after: ControllerBinding {
                generation,
                commitment,
                canonical_head: preview.core().canonical_evm_head,
            },
            transitions: transitions.clone(),
        });
        coordinator.bump_and_persist().unwrap();
        impossible.controller.apply_batch(&transitions).unwrap();
        drop(coordinator);
        assert!(matches!(
            CanonicalCoordinator::open(
                &impossible.canonical_path,
                "manifest-v1",
                &mut impossible.database,
                &mut impossible.controller,
            ),
            Err(CanonicalPersistenceError::ImpossibleCommitOrder)
        ));

        let mut rolled_back = fixture("rolled-back", [0x73; 32]);
        let (mut coordinator, _) = CanonicalCoordinator::open(
            &rolled_back.canonical_path,
            "manifest-v1",
            &mut rolled_back.database,
            &mut rolled_back.controller,
        )
        .unwrap();
        let transitions = canonicalize(&rolled_back.block);
        let controller_before = controller_binding(&rolled_back.controller).unwrap();
        let (generation, commitment) = rolled_back.controller.preview_batch(&transitions).unwrap();
        coordinator.snapshot.pending = Some(CommitIntent {
            operation_id: operation_id(
                &CanonicalMutation::Import {
                    block: rolled_back.block.clone(),
                },
                &transitions,
            )
            .unwrap(),
            phase: CommitPhase::DatabaseCommitted,
            before: rolled_back.genesis.clone(),
            mutation: CanonicalMutation::Import {
                block: rolled_back.block.clone(),
            },
            controller_before,
            controller_after: ControllerBinding {
                generation,
                commitment,
                canonical_head: Some(rolled_back.block.head.hash),
            },
            transitions,
        });
        coordinator.bump_and_persist().unwrap();
        drop(coordinator);
        assert!(matches!(
            CanonicalCoordinator::open(
                &rolled_back.canonical_path,
                "manifest-v1",
                &mut rolled_back.database,
                &mut rolled_back.controller,
            ),
            Err(CanonicalPersistenceError::DatabaseMismatch)
        ));
    }

    #[test]
    fn stale_sidecar_and_database_head_fail_closed() {
        let mut stale = fixture("stale", [0x81; 32]);
        let (mut coordinator, _) = CanonicalCoordinator::open(
            &stale.canonical_path,
            "manifest-v1",
            &mut stale.database,
            &mut stale.controller,
        )
        .unwrap();
        coordinator
            .commit(
                &mut stale.database,
                &mut stale.controller,
                CanonicalMutation::Import {
                    block: stale.block.clone(),
                },
                canonicalize(&stale.block),
            )
            .unwrap();
        coordinator
            .snapshot
            .canonical_blocks
            .last_mut()
            .unwrap()
            .sidecar
            .as_mut()
            .unwrap()
            .drivechain_root[0] ^= 1;
        coordinator.bump_and_persist().unwrap();
        drop(coordinator);
        assert!(matches!(
            CanonicalCoordinator::open(
                &stale.canonical_path,
                "manifest-v1",
                &mut stale.database,
                &mut stale.controller,
            ),
            Err(CanonicalPersistenceError::StaleSidecar)
        ));

        let mut mismatch = fixture("head-mismatch", [0x82; 32]);
        let (coordinator, _) = CanonicalCoordinator::open(
            &mismatch.canonical_path,
            "manifest-v1",
            &mut mismatch.database,
            &mut mismatch.controller,
        )
        .unwrap();
        drop(coordinator);
        mismatch.database.chain[0].state_root[0] ^= 1;
        assert!(matches!(
            CanonicalCoordinator::open(
                &mismatch.canonical_path,
                "manifest-v1",
                &mut mismatch.database,
                &mut mismatch.controller,
            ),
            Err(CanonicalPersistenceError::DatabaseMismatch)
        ));
    }

    #[test]
    fn empty_controller_batch_is_rejected_without_mutation() {
        let fixture = fixture("empty", [0x91; 32]);
        let generation = fixture.controller.generation();
        let commitment = fixture.controller.journal().commitment().unwrap();
        assert!(fixture.controller.preview_batch(&[]).is_err());
        assert_eq!(fixture.controller.generation(), generation);
        assert_eq!(
            fixture.controller.journal().commitment().unwrap(),
            commitment
        );
    }

    #[test]
    #[ignore = "worker invoked by process_kill_recovers_every_commit_boundary"]
    fn canonical_process_kill_worker() {
        let directory = PathBuf::from(
            std::env::var("EVMD_CANONICAL_KILL_DIRECTORY").expect("worker directory"),
        );
        let controller_path = directory.join("controller.json");
        let canonical_path = directory.join("canonical.json");
        let database_path = directory.join("database.json");
        let mut controller = JournalStore::open(&controller_path, "manifest-v1", 6).unwrap();
        let block_hash = [0xc1; 32];
        let parent_anchor = [0xc2; 32];
        let bmm_parent = [0xc3; 32];
        controller
            .apply(Transition::ConnectParent {
                record: parent(parent_anchor, [0; 32], 1, None),
            })
            .unwrap();
        let batch = SystemOperationBatch {
            parent_hash: parent_anchor,
            operations: Vec::new(),
        };
        let sidecar = DrivechainBlockSidecar {
            protocol_version: 2,
            parent_anchor,
            drivechain_root: [0xc4; 32],
            system_operations_root: batch.root().unwrap(),
            withdrawal_root: [0xc5; 32],
            active_m6id: None,
        };
        controller
            .apply(Transition::RegisterCandidate {
                candidate: CandidateRecord {
                    hash: block_hash,
                    parent_evm_hash: [0; 32],
                    number: 1,
                    parent_anchor,
                    sidecar: sidecar.clone(),
                },
            })
            .unwrap();
        controller
            .apply(Transition::RecordSystemBatch {
                candidate_hash: block_hash,
                batch,
            })
            .unwrap();
        controller
            .apply(Transition::ConnectParent {
                record: parent(bmm_parent, parent_anchor, 2, Some(block_hash)),
            })
            .unwrap();
        let genesis = CanonicalHead {
            hash: [0xc6; 32],
            number: 0,
            state_root: [0xc7; 32],
            receipts_root: [0xc8; 32],
        };
        let mut database = FileDatabase::create(database_path, &genesis);
        let block = CanonicalBlockRecord {
            metadata_version: Some(DRIVECHAIN_METADATA_VERSION_V3),
            head: CanonicalHead {
                hash: block_hash,
                number: 1,
                state_root: [0xc9; 32],
                receipts_root: [0xca; 32],
            },
            parent_hash: genesis.hash,
            sidecar: Some(sidecar),
        };
        let (mut coordinator, _) = CanonicalCoordinator::open(
            canonical_path,
            "manifest-v1",
            &mut database,
            &mut controller,
        )
        .unwrap();
        coordinator
            .commit(
                &mut database,
                &mut controller,
                CanonicalMutation::Import {
                    block: block.clone(),
                },
                canonicalize(&block),
            )
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn process_kill_recovers_every_commit_boundary() {
        for boundary in [
            "after_prepare",
            "after_database_commit",
            "after_database_mark",
            "after_controller_commit",
            "after_complete",
        ] {
            let directory = temporary_directory(&format!("process-{boundary}"));
            let marker = directory.join("marker");
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "canonical_persistence::tests::canonical_process_kill_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("EVMD_CANONICAL_KILL_DIRECTORY", &directory)
                .env("EVMD_CANONICAL_KILL_BOUNDARY", boundary)
                .env("EVMD_CANONICAL_KILL_MARKER", &marker)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            while !marker.exists() {
                assert!(Instant::now() < deadline, "worker did not reach {boundary}");
                assert!(
                    child.try_wait().unwrap().is_none(),
                    "worker exited before {boundary}"
                );
                thread::sleep(Duration::from_millis(10));
            }
            assert!(
                Command::new("/bin/kill")
                    .args(["-9", &child.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(!child.wait().unwrap().success());

            let mut controller =
                JournalStore::open(directory.join("controller.json"), "manifest-v1", 6).unwrap();
            let mut database = FileDatabase {
                path: directory.join("database.json"),
            };
            let (coordinator, _) = CanonicalCoordinator::open(
                directory.join("canonical.json"),
                "manifest-v1",
                &mut database,
                &mut controller,
            )
            .unwrap();
            let expected_after = boundary != "after_prepare";
            assert_eq!(
                coordinator.canonical_head().number,
                u64::from(expected_after)
            );
            assert_eq!(
                controller.journal().core().canonical_evm_head.is_some(),
                expected_after
            );
            assert_eq!(
                database.canonical_head().unwrap(),
                coordinator.canonical_head().clone()
            );
            fs::remove_dir_all(directory).unwrap();
        }
    }
}
