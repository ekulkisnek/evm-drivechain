//! Durable SAFE_HALT coordinator for project state around Reth's canonical tree.
//!
//! Reth exclusively owns insertion, forkchoice, the canonical overlay,
//! notifications, and database persistence. This module owns only a
//! checksum-protected intent and the evidence gates that delay controller and
//! sidecar mutation until Reth's durable state has converged.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use drivechain_types::Hash32;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    bmm::PersistedCandidate,
    canonical_persistence::{CanonicalHead, ControllerBinding},
    canonical_tree::{CanonicalConvergenceV1, CanonicalTipV1, verify_canonical_convergence_v1},
};

pub const TREE_CRASH_MARKER_VERSION: u16 = 2;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TreeTransitionKindV1 {
    Connect,
    Unwind,
    Replace,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TreeCrashPhaseV1 {
    Prepared,
    AncestorForkchoicePrevalidated,
    AncestorForkchoiceSubmitted,
    AncestorOverlayNotified,
    AncestorForkchoiceAccepted,
    ExecutedBlocksInserted,
    TargetForkchoicePrevalidated,
    TargetForkchoiceSubmitted,
    TargetOverlayNotified,
    TargetForkchoiceAccepted,
    DatabasePersisted,
    ControllerAndSidecarCommitted,
    Converged,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutedPayloadAddressV1 {
    pub candidate_hash: Hash32,
    pub number: u64,
    pub parent_hash: Hash32,
    pub canonical_block_bytes_sha256: Hash32,
    pub persisted_candidate_sha256: Hash32,
    pub execution_witness_sha256: Hash32,
    pub sidecar_sha256: Hash32,
    pub state_root: Hash32,
    pub receipts_root: Hash32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeTransitionHeadsV1 {
    pub before: CanonicalHead,
    pub ancestor: Option<CanonicalHead>,
    pub after: CanonicalHead,
}

impl ExecutedPayloadAddressV1 {
    pub fn from_candidate(candidate: &PersistedCandidate) -> Result<Self, TreeCoordinatorError> {
        candidate
            .validate()
            .map_err(|error| TreeCoordinatorError::Candidate(error.to_string()))?;
        let sidecar = candidate
            .block
            .sidecar
            .as_ref()
            .ok_or(TreeCoordinatorError::MissingSidecar)?;
        Ok(Self {
            candidate_hash: candidate.candidate.hash,
            number: candidate.candidate.number,
            parent_hash: candidate.block.parent_hash,
            canonical_block_bytes_sha256: candidate.canonical_block_bytes_sha256,
            persisted_candidate_sha256: digest_json(candidate)?,
            execution_witness_sha256: digest_json(&candidate.execution_witness)?,
            sidecar_sha256: digest_json(sidecar)?,
            state_root: candidate.block.head.state_root,
            receipts_root: candidate.block.head.receipts_root,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PreparedTreeTransitionV1 {
    pub version: u16,
    pub operation_id: Hash32,
    pub kind: TreeTransitionKindV1,
    pub phase: TreeCrashPhaseV1,
    pub before: CanonicalHead,
    pub ancestor: Option<CanonicalHead>,
    pub after: CanonicalHead,
    pub payloads: Vec<ExecutedPayloadAddressV1>,
    pub controller_before: ControllerBinding,
    pub controller_after: ControllerBinding,
    pub controller_transition_sha256: Hash32,
}

impl PreparedTreeTransitionV1 {
    pub fn prepare(
        kind: TreeTransitionKindV1,
        heads: TreeTransitionHeadsV1,
        candidates: &[PersistedCandidate],
        controller_before: ControllerBinding,
        controller_after: ControllerBinding,
        controller_transition_bytes: &[u8],
    ) -> Result<Self, TreeCoordinatorError> {
        let TreeTransitionHeadsV1 {
            before,
            ancestor,
            after,
        } = heads;
        let payloads = candidates
            .iter()
            .map(ExecutedPayloadAddressV1::from_candidate)
            .collect::<Result<Vec<_>, _>>()?;
        validate_shape(kind, &before, ancestor.as_ref(), &after, &payloads)?;
        if !controller_matches_head(&controller_before, &before)
            || !controller_matches_head(&controller_after, &after)
            || controller_after.generation
                != controller_before
                    .generation
                    .checked_add(1)
                    .ok_or(TreeCoordinatorError::InvalidShape)?
        {
            return Err(TreeCoordinatorError::ControllerBinding);
        }
        let controller_transition_sha256 = digest_bytes(controller_transition_bytes);
        let mut marker = Self {
            version: TREE_CRASH_MARKER_VERSION,
            operation_id: [0; 32],
            kind,
            phase: TreeCrashPhaseV1::Prepared,
            before,
            ancestor,
            after,
            payloads,
            controller_before,
            controller_after,
            controller_transition_sha256,
        };
        marker.operation_id = marker.content_address()?;
        Ok(marker)
    }

    pub fn content_address(&self) -> Result<Hash32, TreeCoordinatorError> {
        let mut content = self.clone();
        content.operation_id = [0; 32];
        content.phase = TreeCrashPhaseV1::Prepared;
        digest_json(&content)
    }

    pub fn verify(&self) -> Result<(), TreeCoordinatorError> {
        if self.version != TREE_CRASH_MARKER_VERSION
            || self.operation_id != self.content_address()?
        {
            return Err(TreeCoordinatorError::Checksum);
        }
        validate_shape(
            self.kind,
            &self.before,
            self.ancestor.as_ref(),
            &self.after,
            &self.payloads,
        )?;
        if !phase_is_valid(self.kind, self.phase) {
            return Err(TreeCoordinatorError::InvalidShape);
        }
        if !controller_matches_head(&self.controller_before, &self.before)
            || !controller_matches_head(&self.controller_after, &self.after)
            || self.controller_after.generation
                != self
                    .controller_before
                    .generation
                    .checked_add(1)
                    .ok_or(TreeCoordinatorError::InvalidShape)?
        {
            return Err(TreeCoordinatorError::ControllerBinding);
        }
        Ok(())
    }

    pub fn required_action(&self) -> TreeRequiredActionV1 {
        match self.phase {
            TreeCrashPhaseV1::Prepared => match self.kind {
                TreeTransitionKindV1::Connect => TreeRequiredActionV1::InsertExecutedBlocks,
                TreeTransitionKindV1::Unwind | TreeTransitionKindV1::Replace => {
                    TreeRequiredActionV1::PrevalidateAncestorForkchoice
                }
            },
            TreeCrashPhaseV1::AncestorForkchoicePrevalidated => {
                TreeRequiredActionV1::SubmitAncestorForkchoice
            }
            TreeCrashPhaseV1::AncestorForkchoiceSubmitted => {
                TreeRequiredActionV1::ObserveAncestorOverlay
            }
            TreeCrashPhaseV1::AncestorOverlayNotified => {
                TreeRequiredActionV1::AwaitValidAncestorForkchoice
            }
            TreeCrashPhaseV1::AncestorForkchoiceAccepted => match self.kind {
                TreeTransitionKindV1::Unwind => TreeRequiredActionV1::AwaitDatabasePersistence,
                TreeTransitionKindV1::Replace => TreeRequiredActionV1::InsertExecutedBlocks,
                TreeTransitionKindV1::Connect => TreeRequiredActionV1::SafeHalt,
            },
            TreeCrashPhaseV1::ExecutedBlocksInserted => {
                TreeRequiredActionV1::PrevalidateTargetForkchoice
            }
            TreeCrashPhaseV1::TargetForkchoicePrevalidated => {
                TreeRequiredActionV1::SubmitTargetForkchoice
            }
            TreeCrashPhaseV1::TargetForkchoiceSubmitted => {
                TreeRequiredActionV1::ObserveTargetOverlay
            }
            TreeCrashPhaseV1::TargetOverlayNotified => {
                TreeRequiredActionV1::AwaitValidTargetForkchoice
            }
            TreeCrashPhaseV1::TargetForkchoiceAccepted => {
                TreeRequiredActionV1::AwaitDatabasePersistence
            }
            TreeCrashPhaseV1::DatabasePersisted => TreeRequiredActionV1::CommitControllerAndSidecar,
            TreeCrashPhaseV1::ControllerAndSidecarCommitted => {
                TreeRequiredActionV1::VerifyConvergence
            }
            TreeCrashPhaseV1::Converged => TreeRequiredActionV1::ClearMarker,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeRequiredActionV1 {
    InsertExecutedBlocks,
    PrevalidateAncestorForkchoice,
    SubmitAncestorForkchoice,
    ObserveAncestorOverlay,
    AwaitValidAncestorForkchoice,
    PrevalidateTargetForkchoice,
    SubmitTargetForkchoice,
    ObserveTargetOverlay,
    AwaitValidTargetForkchoice,
    AwaitDatabasePersistence,
    CommitControllerAndSidecar,
    VerifyConvergence,
    ClearMarker,
    SafeHalt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeEvidenceV1 {
    ExactExecutedBlocksInserted,
    AncestorForkchoiceAncestryPrevalidated,
    AncestorForkchoiceSubmitted,
    ExactAncestorCanonicalNotification,
    ValidAncestorForkchoiceResponse,
    TargetForkchoiceAncestryPrevalidated,
    TargetForkchoiceSubmitted,
    ExactTargetCanonicalNotification,
    ValidTargetForkchoiceResponse,
    ExactDatabasePersistence,
    ControllerAndSidecarCommitted,
    ExactConvergence,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TreeCrashEnvelopeV1 {
    checksum: String,
    marker: PreparedTreeTransitionV1,
}

pub struct TreeCrashMarkerStoreV1 {
    path: PathBuf,
    marker: PreparedTreeTransitionV1,
}

impl TreeCrashMarkerStoreV1 {
    pub fn create_new(
        path: impl AsRef<Path>,
        marker: PreparedTreeTransitionV1,
    ) -> Result<Self, TreeCoordinatorError> {
        marker.verify()?;
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(TreeCoordinatorError::PendingMarker);
        }
        let store = Self { path, marker };
        store.persist(true)?;
        Ok(store)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, TreeCoordinatorError> {
        let path = path.as_ref().to_path_buf();
        let mut bytes = Vec::new();
        File::open(&path)?.read_to_end(&mut bytes)?;
        let envelope: TreeCrashEnvelopeV1 = serde_json::from_slice(&bytes)?;
        if envelope.checksum != hex::encode(digest_json(&envelope.marker)?)
            || envelope.marker.verify().is_err()
        {
            return Err(TreeCoordinatorError::Checksum);
        }
        Ok(Self {
            path,
            marker: envelope.marker,
        })
    }

    pub const fn marker(&self) -> &PreparedTreeTransitionV1 {
        &self.marker
    }

    pub fn record(&mut self, evidence: TreeEvidenceV1) -> Result<(), TreeCoordinatorError> {
        let (expected, next) = phase_transition(self.marker.kind, self.marker.phase)?;
        if evidence != expected {
            return Err(TreeCoordinatorError::OutOfOrder);
        }
        self.marker.phase = next;
        self.persist(false)
    }

    pub fn verify_and_record_convergence(
        &mut self,
        observation: &CanonicalConvergenceV1,
    ) -> Result<(), TreeCoordinatorError> {
        if observation.expected != self.marker.after {
            return Err(TreeCoordinatorError::Convergence);
        }
        verify_canonical_convergence_v1(observation)
            .map_err(|_| TreeCoordinatorError::Convergence)?;
        self.record(TreeEvidenceV1::ExactConvergence)
    }

    pub fn restart_action(
        &self,
        database: CanonicalTipV1,
        overlay: CanonicalTipV1,
        controller: CanonicalTipV1,
        sidecar: CanonicalTipV1,
    ) -> TreeRequiredActionV1 {
        let before = CanonicalTipV1::from(&self.marker.before);
        let ancestor = self.marker.ancestor.as_ref().map(CanonicalTipV1::from);
        let after = CanonicalTipV1::from(&self.marker.after);
        if (controller == after || sidecar == after) && database != after {
            return TreeRequiredActionV1::SafeHalt;
        }
        if database == before && overlay == before && controller == before && sidecar == before {
            return match self.marker.kind {
                TreeTransitionKindV1::Connect => TreeRequiredActionV1::InsertExecutedBlocks,
                TreeTransitionKindV1::Unwind | TreeTransitionKindV1::Replace => {
                    TreeRequiredActionV1::PrevalidateAncestorForkchoice
                }
            };
        }
        if self.marker.kind == TreeTransitionKindV1::Replace
            && ancestor.is_some_and(|tip| overlay == tip)
            && (database == before || ancestor.is_some_and(|tip| database == tip))
            && controller == before
            && sidecar == before
        {
            return TreeRequiredActionV1::InsertExecutedBlocks;
        }
        if database == before && overlay == after && controller == before && sidecar == before {
            return TreeRequiredActionV1::AwaitDatabasePersistence;
        }
        if database == after && overlay == after && controller == before && sidecar == before {
            return TreeRequiredActionV1::CommitControllerAndSidecar;
        }
        if database == after && overlay == after && controller == after && sidecar == after {
            return TreeRequiredActionV1::VerifyConvergence;
        }
        TreeRequiredActionV1::SafeHalt
    }

    /// Reconciles a stale crash-marker phase with independently observed,
    /// authoritative cross-layer state. This may only rewind or advance to one
    /// of the exact durable boundaries returned by [`Self::restart_action`].
    /// No caller-selected phase is accepted.
    pub fn reconcile_restart(
        &mut self,
        database: CanonicalTipV1,
        overlay: CanonicalTipV1,
        controller: CanonicalTipV1,
        sidecar: CanonicalTipV1,
    ) -> Result<TreeRequiredActionV1, TreeCoordinatorError> {
        let action = self.restart_action(database, overlay, controller, sidecar);
        let phase = match (self.marker.kind, action) {
            (TreeTransitionKindV1::Connect, TreeRequiredActionV1::InsertExecutedBlocks)
            | (
                TreeTransitionKindV1::Unwind | TreeTransitionKindV1::Replace,
                TreeRequiredActionV1::PrevalidateAncestorForkchoice,
            ) => TreeCrashPhaseV1::Prepared,
            (TreeTransitionKindV1::Replace, TreeRequiredActionV1::InsertExecutedBlocks) => {
                TreeCrashPhaseV1::AncestorForkchoiceAccepted
            }
            (TreeTransitionKindV1::Unwind, TreeRequiredActionV1::AwaitDatabasePersistence) => {
                TreeCrashPhaseV1::AncestorForkchoiceAccepted
            }
            (
                TreeTransitionKindV1::Connect | TreeTransitionKindV1::Replace,
                TreeRequiredActionV1::AwaitDatabasePersistence,
            ) => TreeCrashPhaseV1::TargetForkchoiceAccepted,
            (_, TreeRequiredActionV1::CommitControllerAndSidecar) => {
                TreeCrashPhaseV1::DatabasePersisted
            }
            (_, TreeRequiredActionV1::VerifyConvergence) => {
                TreeCrashPhaseV1::ControllerAndSidecarCommitted
            }
            (_, TreeRequiredActionV1::SafeHalt) => return Err(TreeCoordinatorError::Convergence),
            _ => return Err(TreeCoordinatorError::InvalidRecovery),
        };
        if self.marker.phase != phase {
            self.marker.phase = phase;
            self.persist(false)?;
        }
        Ok(action)
    }

    pub fn clear(self, operation_id: Hash32) -> Result<(), TreeCoordinatorError> {
        if self.marker.phase != TreeCrashPhaseV1::Converged
            || self.marker.operation_id != operation_id
        {
            return Err(TreeCoordinatorError::NotConverged);
        }
        fs::remove_file(&self.path)?;
        sync_parent(&self.path)?;
        Ok(())
    }

    fn persist(&self, create_new: bool) -> Result<(), TreeCoordinatorError> {
        let envelope = TreeCrashEnvelopeV1 {
            checksum: hex::encode(digest_json(&self.marker)?),
            marker: self.marker.clone(),
        };
        let bytes = serde_json::to_vec(&envelope)?;
        if create_new {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&self.path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            sync_parent(&self.path)?;
            return Ok(());
        }
        let tmp = self.path.with_extension(format!(
            "tmp-{}",
            hex::encode(&self.marker.operation_id[..8])
        ));
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, &self.path)?;
        sync_parent(&self.path)
    }
}

#[derive(Debug, Error)]
pub enum TreeCoordinatorError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("candidate is invalid: {0}")]
    Candidate(String),
    #[error("candidate sidecar is absent")]
    MissingSidecar,
    #[error("transition shape is invalid")]
    InvalidShape,
    #[error("controller before/after binding is invalid")]
    ControllerBinding,
    #[error("marker or content address checksum differs")]
    Checksum,
    #[error("another crash marker already exists; SAFE_HALT")]
    PendingMarker,
    #[error("evidence arrived out of order; SAFE_HALT")]
    OutOfOrder,
    #[error("marker is already converged")]
    AlreadyConverged,
    #[error("cross-layer convergence differs; SAFE_HALT")]
    Convergence,
    #[error("authoritative restart state cannot map to a durable phase; SAFE_HALT")]
    InvalidRecovery,
    #[error("marker cannot be cleared before exact convergence")]
    NotConverged,
}

fn phase_transition(
    kind: TreeTransitionKindV1,
    phase: TreeCrashPhaseV1,
) -> Result<(TreeEvidenceV1, TreeCrashPhaseV1), TreeCoordinatorError> {
    let transition = match (kind, phase) {
        (TreeTransitionKindV1::Connect, TreeCrashPhaseV1::Prepared)
        | (TreeTransitionKindV1::Replace, TreeCrashPhaseV1::AncestorForkchoiceAccepted) => (
            TreeEvidenceV1::ExactExecutedBlocksInserted,
            TreeCrashPhaseV1::ExecutedBlocksInserted,
        ),
        (
            TreeTransitionKindV1::Unwind | TreeTransitionKindV1::Replace,
            TreeCrashPhaseV1::Prepared,
        ) => (
            TreeEvidenceV1::AncestorForkchoiceAncestryPrevalidated,
            TreeCrashPhaseV1::AncestorForkchoicePrevalidated,
        ),
        (
            TreeTransitionKindV1::Unwind | TreeTransitionKindV1::Replace,
            TreeCrashPhaseV1::AncestorForkchoicePrevalidated,
        ) => (
            TreeEvidenceV1::AncestorForkchoiceSubmitted,
            TreeCrashPhaseV1::AncestorForkchoiceSubmitted,
        ),
        (
            TreeTransitionKindV1::Unwind | TreeTransitionKindV1::Replace,
            TreeCrashPhaseV1::AncestorForkchoiceSubmitted,
        ) => (
            TreeEvidenceV1::ExactAncestorCanonicalNotification,
            TreeCrashPhaseV1::AncestorOverlayNotified,
        ),
        (
            TreeTransitionKindV1::Unwind | TreeTransitionKindV1::Replace,
            TreeCrashPhaseV1::AncestorOverlayNotified,
        ) => (
            TreeEvidenceV1::ValidAncestorForkchoiceResponse,
            TreeCrashPhaseV1::AncestorForkchoiceAccepted,
        ),
        (
            TreeTransitionKindV1::Connect | TreeTransitionKindV1::Replace,
            TreeCrashPhaseV1::ExecutedBlocksInserted,
        ) => (
            TreeEvidenceV1::TargetForkchoiceAncestryPrevalidated,
            TreeCrashPhaseV1::TargetForkchoicePrevalidated,
        ),
        (
            TreeTransitionKindV1::Connect | TreeTransitionKindV1::Replace,
            TreeCrashPhaseV1::TargetForkchoicePrevalidated,
        ) => (
            TreeEvidenceV1::TargetForkchoiceSubmitted,
            TreeCrashPhaseV1::TargetForkchoiceSubmitted,
        ),
        (
            TreeTransitionKindV1::Connect | TreeTransitionKindV1::Replace,
            TreeCrashPhaseV1::TargetForkchoiceSubmitted,
        ) => (
            TreeEvidenceV1::ExactTargetCanonicalNotification,
            TreeCrashPhaseV1::TargetOverlayNotified,
        ),
        (
            TreeTransitionKindV1::Connect | TreeTransitionKindV1::Replace,
            TreeCrashPhaseV1::TargetOverlayNotified,
        ) => (
            TreeEvidenceV1::ValidTargetForkchoiceResponse,
            TreeCrashPhaseV1::TargetForkchoiceAccepted,
        ),
        (TreeTransitionKindV1::Unwind, TreeCrashPhaseV1::AncestorForkchoiceAccepted)
        | (
            TreeTransitionKindV1::Connect | TreeTransitionKindV1::Replace,
            TreeCrashPhaseV1::TargetForkchoiceAccepted,
        ) => (
            TreeEvidenceV1::ExactDatabasePersistence,
            TreeCrashPhaseV1::DatabasePersisted,
        ),
        (_, TreeCrashPhaseV1::DatabasePersisted) => (
            TreeEvidenceV1::ControllerAndSidecarCommitted,
            TreeCrashPhaseV1::ControllerAndSidecarCommitted,
        ),
        (_, TreeCrashPhaseV1::ControllerAndSidecarCommitted) => (
            TreeEvidenceV1::ExactConvergence,
            TreeCrashPhaseV1::Converged,
        ),
        (_, TreeCrashPhaseV1::Converged) => return Err(TreeCoordinatorError::AlreadyConverged),
        _ => return Err(TreeCoordinatorError::OutOfOrder),
    };
    Ok(transition)
}

fn phase_is_valid(kind: TreeTransitionKindV1, phase: TreeCrashPhaseV1) -> bool {
    match phase {
        TreeCrashPhaseV1::Prepared
        | TreeCrashPhaseV1::DatabasePersisted
        | TreeCrashPhaseV1::ControllerAndSidecarCommitted
        | TreeCrashPhaseV1::Converged => true,
        TreeCrashPhaseV1::AncestorForkchoicePrevalidated
        | TreeCrashPhaseV1::AncestorForkchoiceSubmitted
        | TreeCrashPhaseV1::AncestorOverlayNotified
        | TreeCrashPhaseV1::AncestorForkchoiceAccepted => matches!(
            kind,
            TreeTransitionKindV1::Unwind | TreeTransitionKindV1::Replace
        ),
        TreeCrashPhaseV1::ExecutedBlocksInserted
        | TreeCrashPhaseV1::TargetForkchoicePrevalidated
        | TreeCrashPhaseV1::TargetForkchoiceSubmitted
        | TreeCrashPhaseV1::TargetOverlayNotified
        | TreeCrashPhaseV1::TargetForkchoiceAccepted => matches!(
            kind,
            TreeTransitionKindV1::Connect | TreeTransitionKindV1::Replace
        ),
    }
}

fn validate_shape(
    kind: TreeTransitionKindV1,
    before: &CanonicalHead,
    ancestor: Option<&CanonicalHead>,
    after: &CanonicalHead,
    payloads: &[ExecutedPayloadAddressV1],
) -> Result<(), TreeCoordinatorError> {
    match kind {
        TreeTransitionKindV1::Connect => {
            let first_number = before
                .number
                .checked_add(1)
                .ok_or(TreeCoordinatorError::InvalidShape)?;
            if ancestor.is_some()
                || payloads.is_empty()
                || payloads.first().is_some_and(|payload| {
                    payload.parent_hash != before.hash || payload.number != first_number
                })
                || payloads.last().is_some_and(|payload| {
                    payload.candidate_hash != after.hash
                        || payload.number != after.number
                        || payload.state_root != after.state_root
                        || payload.receipts_root != after.receipts_root
                })
            {
                return Err(TreeCoordinatorError::InvalidShape);
            }
        }
        TreeTransitionKindV1::Unwind => {
            if !payloads.is_empty() || after.number >= before.number || ancestor != Some(after) {
                return Err(TreeCoordinatorError::InvalidShape);
            }
        }
        TreeTransitionKindV1::Replace => {
            let ancestor = ancestor.ok_or(TreeCoordinatorError::InvalidShape)?;
            if payloads.is_empty()
                || ancestor.number >= before.number
                || payloads.first().is_some_and(|payload| {
                    payload.parent_hash != ancestor.hash
                        || payload.number != ancestor.number.saturating_add(1)
                })
                || payloads.last().is_some_and(|payload| {
                    payload.candidate_hash != after.hash
                        || payload.number != after.number
                        || payload.state_root != after.state_root
                        || payload.receipts_root != after.receipts_root
                })
            {
                return Err(TreeCoordinatorError::InvalidShape);
            }
        }
    }
    if payloads.windows(2).any(|pair| {
        pair[1].parent_hash != pair[0].candidate_hash
            || pair[1].number != pair[0].number.saturating_add(1)
    }) {
        return Err(TreeCoordinatorError::InvalidShape);
    }
    Ok(())
}

fn controller_matches_head(binding: &ControllerBinding, head: &CanonicalHead) -> bool {
    binding.canonical_head == Some(head.hash)
        || (head.number == 0 && binding.canonical_head.is_none())
}

fn digest_json<T: Serialize>(value: &T) -> Result<Hash32, TreeCoordinatorError> {
    Ok(digest_bytes(&serde_json::to_vec(value)?))
}

fn digest_bytes(bytes: &[u8]) -> Hash32 {
    Hash32::from(Sha256::digest(bytes))
}

fn sync_parent(path: &Path) -> Result<(), TreeCoordinatorError> {
    let parent = path.parent().ok_or(TreeCoordinatorError::InvalidShape)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn hash(byte: u8) -> Hash32 {
        [byte; 32]
    }

    fn head(byte: u8, number: u64) -> CanonicalHead {
        CanonicalHead {
            hash: hash(byte),
            number,
            state_root: hash(byte.wrapping_add(1)),
            receipts_root: hash(byte.wrapping_add(2)),
        }
    }

    fn marker() -> PreparedTreeTransitionV1 {
        let before = head(1, 7);
        let after = head(2, 8);
        let mut marker = PreparedTreeTransitionV1 {
            version: TREE_CRASH_MARKER_VERSION,
            operation_id: [0; 32],
            kind: TreeTransitionKindV1::Connect,
            phase: TreeCrashPhaseV1::Prepared,
            before: before.clone(),
            ancestor: None,
            after: after.clone(),
            payloads: vec![ExecutedPayloadAddressV1 {
                candidate_hash: after.hash,
                number: after.number,
                parent_hash: before.hash,
                canonical_block_bytes_sha256: hash(10),
                persisted_candidate_sha256: hash(11),
                execution_witness_sha256: hash(12),
                sidecar_sha256: hash(13),
                state_root: after.state_root,
                receipts_root: after.receipts_root,
            }],
            controller_before: ControllerBinding {
                generation: 5,
                commitment: hash(20),
                canonical_head: Some(before.hash),
            },
            controller_after: ControllerBinding {
                generation: 6,
                commitment: hash(21),
                canonical_head: Some(after.hash),
            },
            controller_transition_sha256: hash(22),
        };
        marker.operation_id = marker.content_address().unwrap();
        marker
    }

    fn replacement_marker() -> PreparedTreeTransitionV1 {
        let mut marker = marker();
        marker.kind = TreeTransitionKindV1::Replace;
        marker.before = head(3, 8);
        marker.ancestor = Some(head(1, 7));
        marker.after = head(2, 8);
        marker.payloads[0].parent_hash = marker.ancestor.as_ref().unwrap().hash;
        marker.payloads[0].number = 8;
        marker.payloads[0].candidate_hash = marker.after.hash;
        marker.payloads[0].state_root = marker.after.state_root;
        marker.payloads[0].receipts_root = marker.after.receipts_root;
        marker.controller_before.canonical_head = Some(marker.before.hash);
        marker.controller_after.canonical_head = Some(marker.after.hash);
        marker.operation_id = marker.content_address().unwrap();
        marker
    }

    fn unwind_marker() -> PreparedTreeTransitionV1 {
        let mut marker = replacement_marker();
        marker.kind = TreeTransitionKindV1::Unwind;
        marker.after = marker.ancestor.clone().unwrap();
        marker.payloads.clear();
        marker.controller_after.canonical_head = Some(marker.after.hash);
        marker.operation_id = marker.content_address().unwrap();
        marker
    }

    fn marker_path(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "evmdc-tree-marker-{label}-{}-{nonce}.json",
            std::process::id()
        ))
    }

    #[test]
    fn marker_is_content_addressed_and_create_new() {
        let path = marker_path("identity");
        let store = TreeCrashMarkerStoreV1::create_new(&path, marker()).unwrap();
        assert_eq!(
            TreeCrashMarkerStoreV1::open(&path)
                .unwrap()
                .marker()
                .operation_id,
            store.marker().operation_id
        );
        assert!(matches!(
            TreeCrashMarkerStoreV1::create_new(&path, marker()),
            Err(TreeCoordinatorError::PendingMarker)
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn evidence_order_is_exact_and_durable() {
        let path = marker_path("order");
        let mut store = TreeCrashMarkerStoreV1::create_new(&path, marker()).unwrap();
        let sequence = [
            TreeEvidenceV1::ExactExecutedBlocksInserted,
            TreeEvidenceV1::TargetForkchoiceAncestryPrevalidated,
            TreeEvidenceV1::TargetForkchoiceSubmitted,
            TreeEvidenceV1::ExactTargetCanonicalNotification,
            TreeEvidenceV1::ValidTargetForkchoiceResponse,
            TreeEvidenceV1::ExactDatabasePersistence,
            TreeEvidenceV1::ControllerAndSidecarCommitted,
            TreeEvidenceV1::ExactConvergence,
        ];
        for evidence in sequence {
            store.record(evidence).unwrap();
            store = TreeCrashMarkerStoreV1::open(&path).unwrap();
        }
        let operation = store.marker().operation_id;
        store.clear(operation).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn replacement_requires_durable_unwind_before_payload_insertion() {
        let path = marker_path("replacement-order");
        let mut store = TreeCrashMarkerStoreV1::create_new(&path, replacement_marker()).unwrap();
        let sequence = [
            (
                TreeRequiredActionV1::PrevalidateAncestorForkchoice,
                TreeEvidenceV1::AncestorForkchoiceAncestryPrevalidated,
            ),
            (
                TreeRequiredActionV1::SubmitAncestorForkchoice,
                TreeEvidenceV1::AncestorForkchoiceSubmitted,
            ),
            (
                TreeRequiredActionV1::ObserveAncestorOverlay,
                TreeEvidenceV1::ExactAncestorCanonicalNotification,
            ),
            (
                TreeRequiredActionV1::AwaitValidAncestorForkchoice,
                TreeEvidenceV1::ValidAncestorForkchoiceResponse,
            ),
            (
                TreeRequiredActionV1::InsertExecutedBlocks,
                TreeEvidenceV1::ExactExecutedBlocksInserted,
            ),
            (
                TreeRequiredActionV1::PrevalidateTargetForkchoice,
                TreeEvidenceV1::TargetForkchoiceAncestryPrevalidated,
            ),
            (
                TreeRequiredActionV1::SubmitTargetForkchoice,
                TreeEvidenceV1::TargetForkchoiceSubmitted,
            ),
            (
                TreeRequiredActionV1::ObserveTargetOverlay,
                TreeEvidenceV1::ExactTargetCanonicalNotification,
            ),
            (
                TreeRequiredActionV1::AwaitValidTargetForkchoice,
                TreeEvidenceV1::ValidTargetForkchoiceResponse,
            ),
            (
                TreeRequiredActionV1::AwaitDatabasePersistence,
                TreeEvidenceV1::ExactDatabasePersistence,
            ),
            (
                TreeRequiredActionV1::CommitControllerAndSidecar,
                TreeEvidenceV1::ControllerAndSidecarCommitted,
            ),
            (
                TreeRequiredActionV1::VerifyConvergence,
                TreeEvidenceV1::ExactConvergence,
            ),
        ];
        for (action, evidence) in sequence {
            assert_eq!(store.marker().required_action(), action);
            store.record(evidence).unwrap();
            store = TreeCrashMarkerStoreV1::open(&path).unwrap();
        }
        assert_eq!(
            store.marker().required_action(),
            TreeRequiredActionV1::ClearMarker
        );
        let operation = store.marker().operation_id;
        store.clear(operation).unwrap();
    }

    #[test]
    fn pure_unwind_never_enters_payload_or_target_forkchoice_phases() {
        let path = marker_path("unwind-order");
        let mut store = TreeCrashMarkerStoreV1::create_new(&path, unwind_marker()).unwrap();
        let sequence = [
            TreeEvidenceV1::AncestorForkchoiceAncestryPrevalidated,
            TreeEvidenceV1::AncestorForkchoiceSubmitted,
            TreeEvidenceV1::ExactAncestorCanonicalNotification,
            TreeEvidenceV1::ValidAncestorForkchoiceResponse,
            TreeEvidenceV1::ExactDatabasePersistence,
            TreeEvidenceV1::ControllerAndSidecarCommitted,
            TreeEvidenceV1::ExactConvergence,
        ];
        for evidence in sequence {
            store.record(evidence).unwrap();
            store = TreeCrashMarkerStoreV1::open(&path).unwrap();
        }
        assert_eq!(
            store.marker().required_action(),
            TreeRequiredActionV1::ClearMarker
        );
        let operation = store.marker().operation_id;
        store.clear(operation).unwrap();
    }

    #[test]
    fn replacement_restart_at_authenticated_ancestor_resumes_with_insertion() {
        let path = marker_path("replacement-restart");
        let store = TreeCrashMarkerStoreV1::create_new(&path, replacement_marker()).unwrap();
        let before = CanonicalTipV1::from(&store.marker().before);
        let ancestor = CanonicalTipV1::from(store.marker().ancestor.as_ref().unwrap());
        assert_eq!(
            store.restart_action(before, ancestor, before, before),
            TreeRequiredActionV1::InsertExecutedBlocks
        );
        assert_eq!(
            store.restart_action(ancestor, ancestor, before, before),
            TreeRequiredActionV1::InsertExecutedBlocks
        );
        fs::remove_file(path).unwrap();

        let stale_path = marker_path("replacement-stale-phase");
        let mut stale = replacement_marker();
        stale.phase = TreeCrashPhaseV1::TargetForkchoiceAccepted;
        let stale_store = TreeCrashMarkerStoreV1::create_new(&stale_path, stale).unwrap();
        assert_eq!(
            stale_store.restart_action(before, before, before, before),
            TreeRequiredActionV1::PrevalidateAncestorForkchoice
        );
        fs::remove_file(stale_path).unwrap();
    }

    #[test]
    fn restart_reconciliation_rewinds_only_to_authoritative_durable_boundaries() {
        let path = marker_path("restart-reconcile");
        let mut stale = replacement_marker();
        stale.phase = TreeCrashPhaseV1::TargetForkchoiceAccepted;
        let mut store = TreeCrashMarkerStoreV1::create_new(&path, stale).unwrap();
        let before = CanonicalTipV1::from(&store.marker().before);
        let ancestor = CanonicalTipV1::from(store.marker().ancestor.as_ref().unwrap());
        let after = CanonicalTipV1::from(&store.marker().after);

        assert_eq!(
            store
                .reconcile_restart(before, before, before, before)
                .unwrap(),
            TreeRequiredActionV1::PrevalidateAncestorForkchoice
        );
        assert_eq!(store.marker().phase, TreeCrashPhaseV1::Prepared);
        let mut store = TreeCrashMarkerStoreV1::open(&path).unwrap();
        assert_eq!(store.marker().phase, TreeCrashPhaseV1::Prepared);

        assert_eq!(
            store
                .reconcile_restart(before, ancestor, before, before)
                .unwrap(),
            TreeRequiredActionV1::InsertExecutedBlocks
        );
        assert_eq!(
            store.marker().phase,
            TreeCrashPhaseV1::AncestorForkchoiceAccepted
        );

        assert_eq!(
            store
                .reconcile_restart(after, after, before, before)
                .unwrap(),
            TreeRequiredActionV1::CommitControllerAndSidecar
        );
        assert_eq!(store.marker().phase, TreeCrashPhaseV1::DatabasePersisted);

        assert!(matches!(
            store.reconcile_restart(before, before, after, before),
            Err(TreeCoordinatorError::Convergence)
        ));
        assert_eq!(store.marker().phase, TreeCrashPhaseV1::DatabasePersisted);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn out_of_order_evidence_fails_closed() {
        let path = marker_path("order-fail");
        let mut store = TreeCrashMarkerStoreV1::create_new(&path, marker()).unwrap();
        assert!(matches!(
            store.record(TreeEvidenceV1::TargetForkchoiceSubmitted),
            Err(TreeCoordinatorError::OutOfOrder)
        ));
        assert_eq!(store.marker().phase, TreeCrashPhaseV1::Prepared);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn legacy_marker_and_missing_replacement_ancestor_fail_before_creation() {
        let legacy_path = marker_path("legacy");
        let mut legacy = marker();
        legacy.version = 1;
        legacy.operation_id = legacy.content_address().unwrap();
        assert!(matches!(
            TreeCrashMarkerStoreV1::create_new(&legacy_path, legacy),
            Err(TreeCoordinatorError::Checksum)
        ));
        assert!(!legacy_path.exists());

        let replacement_path = marker_path("missing-ancestor");
        let mut replacement = replacement_marker();
        replacement.ancestor = None;
        replacement.operation_id = replacement.content_address().unwrap();
        assert!(matches!(
            TreeCrashMarkerStoreV1::create_new(&replacement_path, replacement),
            Err(TreeCoordinatorError::InvalidShape)
        ));
        assert!(!replacement_path.exists());

        let phase_path = marker_path("invalid-phase");
        let mut connect = marker();
        connect.phase = TreeCrashPhaseV1::AncestorForkchoiceSubmitted;
        assert!(matches!(
            TreeCrashMarkerStoreV1::create_new(&phase_path, connect),
            Err(TreeCoordinatorError::InvalidShape)
        ));
        assert!(!phase_path.exists());
    }

    #[test]
    fn project_ahead_of_database_safe_halts() {
        let path = marker_path("ahead");
        let store = TreeCrashMarkerStoreV1::create_new(&path, marker()).unwrap();
        let before = CanonicalTipV1::from(&store.marker().before);
        let after = CanonicalTipV1::from(&store.marker().after);
        assert_eq!(
            store.restart_action(before, before, after, before),
            TreeRequiredActionV1::SafeHalt
        );
        assert_eq!(
            store.restart_action(before, before, before, after),
            TreeRequiredActionV1::SafeHalt
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn restart_matrix_is_deterministic() {
        let path = marker_path("restart");
        let store = TreeCrashMarkerStoreV1::create_new(&path, marker()).unwrap();
        let before = CanonicalTipV1::from(&store.marker().before);
        let after = CanonicalTipV1::from(&store.marker().after);
        assert_eq!(
            store.restart_action(before, before, before, before),
            TreeRequiredActionV1::InsertExecutedBlocks
        );
        assert_eq!(
            store.restart_action(before, after, before, before),
            TreeRequiredActionV1::AwaitDatabasePersistence
        );
        assert_eq!(
            store.restart_action(after, after, before, before),
            TreeRequiredActionV1::CommitControllerAndSidecar
        );
        assert_eq!(
            store.restart_action(after, after, after, after),
            TreeRequiredActionV1::VerifyConvergence
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn tampered_marker_is_rejected() {
        let path = marker_path("tamper");
        TreeCrashMarkerStoreV1::create_new(&path, marker()).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let index = bytes.len() / 2;
        bytes[index] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(TreeCrashMarkerStoreV1::open(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
