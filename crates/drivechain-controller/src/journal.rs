//! Versioned, replayable controller journal.
//!
//! Every accepted change is appended as a transition and the derived state is
//! persisted in the same checksum-protected atomic snapshot. A canonical
//! parent disconnect restores the exact state captured before its connect,
//! including later EVM, withdrawal, CTIP, and system-operation changes.

use std::{
    cmp::Ordering,
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use drivechain_adapter::compare_cumulative_work;
use drivechain_types::{
    BundleOutcome, Deposit, DrivechainBlockSidecar, EncodingError, Hash32, ParentEvent,
    ParentEventTag, PendingWithdrawalEntry, SupplySnapshot, SystemOperationBatch, WithdrawalBundle,
    WithdrawalRequest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::m6::{authenticate_successful_m6, successful_m6_ctip_value, transaction_id};
use crate::monetary::{MonetaryError, MonetaryState};
use crate::withdrawal_network_policy::SelectedWithdrawalBundle;

const JOURNAL_VERSION: u16 = 4;
const STORE_VERSION: u16 = 5;
const COMMITMENT_DOMAIN: &[u8] = b"evmdc/controller-journal/v4\0";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CtipRecord {
    pub txid: Hash32,
    pub vout: u32,
    pub value_parent_atomic: u64,
    pub sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ParentRecord {
    pub hash: Hash32,
    pub previous_hash: Hash32,
    pub height: u32,
    pub timestamp: u64,
    pub cumulative_work: Hash32,
    pub bmm_commitment: Option<Hash32>,
    pub events: Vec<ParentEvent>,
    pub ctip_after: Option<CtipRecord>,
    /// Exact protobuf response bytes or an equivalent authenticated capture.
    pub raw_enforcer_response: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CandidateRecord {
    pub hash: Hash32,
    pub parent_evm_hash: Hash32,
    pub number: u64,
    /// Parent tip used to build the candidate. A later parent block commits it.
    pub parent_anchor: Hash32,
    pub sidecar: DrivechainBlockSidecar,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BundleTerminalEvidence {
    pub outcome: BundleOutcome,
    pub cursor: drivechain_types::Cursor,
    pub ctip_before: CtipRecord,
    pub ctip_after: CtipRecord,
    /// Present only for success; exact canonical parent transaction bytes.
    pub successful_transaction: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BundleEvidenceRecord {
    pub bundle_id: Hash32,
    pub m6id: Hash32,
    pub broadcast_attempted: bool,
    pub broadcast_acknowledged: bool,
    pub submitted_at: Option<drivechain_types::Cursor>,
    pub replaced_by: Option<Hash32>,
    pub terminal: Option<BundleTerminalEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedBundleParentEvent<'a> {
    Submitted {
        m6id: Hash32,
    },
    Failed {
        m6id: Hash32,
    },
    Succeeded {
        m6id: Hash32,
        sequence: u64,
        transaction: &'a [u8],
    },
}

pub fn decode_bundle_parent_event(
    tag: ParentEventTag,
    payload: &[u8],
) -> Result<DecodedBundleParentEvent<'_>, JournalError> {
    let m6id: Hash32 = payload
        .get(..32)
        .ok_or(JournalError::UnauthenticatedOutcome)?
        .try_into()
        .map_err(|_| JournalError::UnauthenticatedOutcome)?;
    match tag {
        ParentEventTag::BundleSubmitted if payload.len() == 32 => {
            Ok(DecodedBundleParentEvent::Submitted { m6id })
        }
        ParentEventTag::BundleFailed if payload.len() == 32 => {
            Ok(DecodedBundleParentEvent::Failed { m6id })
        }
        ParentEventTag::BundleSucceeded if payload.len() > 40 => {
            let sequence = u64::from_be_bytes(
                payload[32..40]
                    .try_into()
                    .map_err(|_| JournalError::UnauthenticatedOutcome)?,
            );
            Ok(DecodedBundleParentEvent::Succeeded {
                m6id,
                sequence,
                transaction: &payload[40..],
            })
        }
        _ => Err(JournalError::UnauthenticatedOutcome),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum HaltReason {
    MissingCandidateData { candidate_hash: Hash32 },
    ParentDisagreement,
    MissingHistory,
    CtipMismatch,
    CorruptState,
    WithdrawalInvariant,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JournalCore {
    pub parents: Vec<ParentRecord>,
    pub monetary: MonetaryState,
    pub next_deposit_sequence: u64,
    pub candidates: BTreeMap<String, CandidateRecord>,
    pub canonical_evm_head: Option<Hash32>,
    pub system_batches: BTreeMap<String, SystemOperationBatch>,
    pub ctip: Option<CtipRecord>,
    pub bundle_evidence: BTreeMap<String, BundleEvidenceRecord>,
    pub halted: Option<HaltReason>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Transition {
    ConnectParent {
        record: ParentRecord,
    },
    DisconnectParent {
        hash: Hash32,
        raw_enforcer_response: Vec<u8>,
    },
    RegisterCandidate {
        candidate: CandidateRecord,
    },
    RecordSystemBatch {
        candidate_hash: Hash32,
        batch: SystemOperationBatch,
    },
    Canonicalize {
        candidate_hash: Hash32,
    },
    RequestWithdrawal {
        request: WithdrawalRequest,
    },
    AddBundle {
        bundle: WithdrawalBundle,
    },
    ReplaceBundle {
        old_bundle_id: Hash32,
        successor: WithdrawalBundle,
    },
    MarkBundleBroadcastAttempt {
        bundle_id: Hash32,
    },
    MarkBundleBroadcastAcknowledged {
        bundle_id: Hash32,
    },
    Halt {
        reason: HaltReason,
    },
    Resume {
        cleared: HaltReason,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    version: u16,
    sidechain_slot: u8,
    transitions: Vec<Transition>,
    core: JournalCore,
}

impl Journal {
    pub fn new(sidechain_slot: u8) -> Self {
        Self {
            version: JOURNAL_VERSION,
            sidechain_slot,
            transitions: Vec::new(),
            core: JournalCore::default(),
        }
    }

    pub fn core(&self) -> &JournalCore {
        &self.core
    }

    pub fn transitions(&self) -> &[Transition] {
        &self.transitions
    }

    pub fn supply(&self) -> SupplySnapshot {
        self.core.monetary.snapshot()
    }

    pub fn pending_withdrawal_entries(&self) -> Result<Vec<PendingWithdrawalEntry>, JournalError> {
        Ok(self.core.monetary.pending_withdrawal_entries()?)
    }

    pub fn select_next_withdrawal_bundle(
        &self,
    ) -> Result<Option<SelectedWithdrawalBundle>, JournalError> {
        if self.core.halted.is_some() {
            return Err(JournalError::Halted);
        }
        if self.core.monetary.pending_withdrawal_entries()?.is_empty() {
            return Ok(None);
        }
        self.verify_ctip()?;
        let ctip = self.core.ctip.ok_or(JournalError::CtipMismatch)?;
        Ok(self
            .core
            .monetary
            .select_next_bundle(ctip.value_parent_atomic)?)
    }

    pub fn commitment(&self) -> Result<Hash32, JournalError> {
        let bytes = serde_json::to_vec(&self.core).map_err(|_| JournalError::Version)?;
        let mut hasher = Sha256::new();
        hasher.update(COMMITMENT_DOMAIN);
        hasher.update(bytes);
        Ok(hasher.finalize().into())
    }

    pub fn apply(&mut self, transition: Transition) -> Result<(), JournalError> {
        if self.version != JOURNAL_VERSION {
            return Err(JournalError::Version);
        }
        let old = self.clone();
        if let Err(error) = self.apply_derived(&transition) {
            *self = old;
            return Err(error);
        }
        self.transitions.push(transition);
        Ok(())
    }

    /// Applies one canonical block's extracted portal requests atomically in
    /// memory. The transition list remains individually replayable, but no
    /// caller can observe or persist a prefix if any request is invalid.
    pub fn apply_withdrawal_batch(
        &mut self,
        requests: &[WithdrawalRequest],
    ) -> Result<(), JournalError> {
        if requests.is_empty()
            || requests
                .windows(2)
                .any(|pair| pair[0].ordering_key() >= pair[1].ordering_key())
        {
            return Err(JournalError::WithdrawalBatchOrder);
        }
        let mut next = self.clone();
        for request in requests {
            next.apply(Transition::RequestWithdrawal {
                request: request.clone(),
            })?;
        }
        *self = next;
        Ok(())
    }

    pub fn verify_rebuild(&self) -> Result<(), JournalError> {
        let rebuilt = Self::rebuild(self.sidechain_slot, &self.transitions)?;
        if rebuilt.core != self.core {
            return Err(JournalError::RebuildMismatch);
        }
        if rebuilt.commitment()? != self.commitment()? || rebuilt.supply() != self.supply() {
            return Err(JournalError::RebuildMismatch);
        }
        Ok(())
    }

    pub fn rebuild(sidechain_slot: u8, transitions: &[Transition]) -> Result<Self, JournalError> {
        let mut rebuilt = Self::new(sidechain_slot);
        for transition in transitions {
            rebuilt.apply(transition.clone())?;
        }
        Ok(rebuilt)
    }

    fn apply_derived(&mut self, transition: &Transition) -> Result<(), JournalError> {
        match transition {
            Transition::ConnectParent { record } => self.connect_parent(record.clone()),
            Transition::DisconnectParent {
                hash,
                raw_enforcer_response,
            } => {
                if raw_enforcer_response.is_empty() {
                    return Err(JournalError::MissingRawEvidence);
                }
                self.disconnect_parent(*hash)
            }
            Transition::RegisterCandidate { candidate } => {
                if self.core.candidates.contains_key(&key(&candidate.hash))
                    || candidate.sidecar.parent_anchor != candidate.parent_anchor
                    || candidate.number == 0
                {
                    return Err(JournalError::Candidate);
                }
                self.core
                    .candidates
                    .insert(key(&candidate.hash), candidate.clone());
                if self.core.halted
                    == Some(HaltReason::MissingCandidateData {
                        candidate_hash: candidate.hash,
                    })
                {
                    self.core.halted = None;
                }
                Ok(())
            }
            Transition::RecordSystemBatch {
                candidate_hash,
                batch,
            } => {
                let candidate = self
                    .core
                    .candidates
                    .get(&key(candidate_hash))
                    .ok_or(JournalError::Candidate)?;
                if batch.parent_hash != candidate.parent_anchor
                    || batch.root()? != candidate.sidecar.system_operations_root
                    || self
                        .core
                        .system_batches
                        .insert(key(candidate_hash), batch.clone())
                        .is_some()
                {
                    return Err(JournalError::SystemBatch);
                }
                Ok(())
            }
            Transition::Canonicalize { candidate_hash } => {
                if self.core.halted.is_some() {
                    return Err(JournalError::Halted);
                }
                let candidate = self
                    .core
                    .candidates
                    .get(&key(candidate_hash))
                    .ok_or(JournalError::Candidate)?;
                if !self.core.system_batches.contains_key(&key(candidate_hash)) {
                    return Err(JournalError::SystemBatch);
                }
                let expected_parent = self.core.canonical_evm_head.unwrap_or([0; 32]);
                if candidate.parent_evm_hash != expected_parent {
                    return Err(JournalError::Candidate);
                }
                let committed = self.core.parents.iter().any(|parent| {
                    parent.previous_hash == candidate.parent_anchor
                        && parent.bmm_commitment == Some(*candidate_hash)
                });
                if !committed {
                    return Err(JournalError::MissingBmmCommitment);
                }
                self.core.canonical_evm_head = Some(*candidate_hash);
                Ok(())
            }
            Transition::RequestWithdrawal { request } => {
                if self.core.halted.is_some() {
                    return Err(JournalError::Halted);
                }
                self.core.monetary.request_withdrawal(request.clone())?;
                Ok(())
            }
            Transition::AddBundle { bundle } => {
                if self.core.halted.is_some() {
                    return Err(JournalError::Halted);
                }
                self.verify_ctip()?;
                let ctip = self.core.ctip.ok_or(JournalError::CtipMismatch)?;
                self.add_bundle_with_ctip(bundle.clone(), ctip.value_parent_atomic)?;
                Ok(())
            }
            Transition::ReplaceBundle {
                old_bundle_id,
                successor,
            } => {
                if self.core.halted.is_some() {
                    return Err(JournalError::Halted);
                }
                let successor_id = self
                    .core
                    .monetary
                    .replace_bundle(*old_bundle_id, successor.clone())?;
                let old = self
                    .core
                    .bundle_evidence
                    .get_mut(&key(old_bundle_id))
                    .ok_or(JournalError::BundleEvidence)?;
                if old.terminal.is_some() || old.replaced_by.replace(successor_id).is_some() {
                    return Err(JournalError::BundleEvidence);
                }
                let m6id = transaction_id(&successor.raw_parent_transaction);
                if self
                    .core
                    .bundle_evidence
                    .insert(
                        key(&successor_id),
                        BundleEvidenceRecord {
                            bundle_id: successor_id,
                            m6id,
                            broadcast_attempted: false,
                            broadcast_acknowledged: false,
                            submitted_at: None,
                            replaced_by: None,
                            terminal: None,
                        },
                    )
                    .is_some()
                {
                    return Err(JournalError::BundleEvidence);
                }
                Ok(())
            }
            Transition::MarkBundleBroadcastAttempt { bundle_id } => {
                let evidence = self
                    .core
                    .bundle_evidence
                    .get_mut(&key(bundle_id))
                    .ok_or(JournalError::BundleEvidence)?;
                if evidence.terminal.is_some()
                    || evidence.submitted_at.is_some()
                    || evidence.broadcast_attempted
                    || evidence.broadcast_acknowledged
                {
                    return Err(JournalError::BundleEvidence);
                }
                evidence.broadcast_attempted = true;
                Ok(())
            }
            Transition::MarkBundleBroadcastAcknowledged { bundle_id } => {
                let evidence = self
                    .core
                    .bundle_evidence
                    .get_mut(&key(bundle_id))
                    .ok_or(JournalError::BundleEvidence)?;
                if evidence.terminal.is_some()
                    || evidence.submitted_at.is_some()
                    || !evidence.broadcast_attempted
                    || evidence.broadcast_acknowledged
                {
                    return Err(JournalError::BundleEvidence);
                }
                evidence.broadcast_acknowledged = true;
                Ok(())
            }
            Transition::Halt { reason } => {
                self.core.halted = Some(reason.clone());
                Ok(())
            }
            Transition::Resume { cleared } => {
                if *cleared == HaltReason::CorruptState
                    || self.core.halted.as_ref() != Some(cleared)
                {
                    return Err(JournalError::Halted);
                }
                self.verify_ctip()?;
                self.core.monetary.verify()?;
                self.core.halted = None;
                Ok(())
            }
        }
    }

    fn connect_parent(&mut self, record: ParentRecord) -> Result<(), JournalError> {
        if record.raw_enforcer_response.is_empty() {
            return Err(JournalError::MissingRawEvidence);
        }
        if let Some(tip) = self.core.parents.last()
            && (record.previous_hash != tip.hash
                || record.height != tip.height + 1
                || compare_cumulative_work(&record.cumulative_work, &tip.cumulative_work)
                    != Ordering::Greater)
        {
            return Err(JournalError::ParentContinuity);
        }
        for (index, event) in record.events.iter().enumerate() {
            if event.cursor.parent_hash != record.hash
                || event.cursor.parent_height != record.height
                || event.cursor.event_index
                    != u32::try_from(index).map_err(|_| JournalError::EventCursor)?
            {
                return Err(JournalError::EventCursor);
            }
        }
        let original_ctip = self.core.ctip;
        let mut event_ctip = original_ctip;
        let mut successful_m6_ctip = None;
        for event in &record.events {
            match event.tag {
                ParentEventTag::Deposit => {
                    let deposit = Deposit::decode(&event.payload)?;
                    let expected_sequence = event_ctip
                        .map_or(Ok(self.core.next_deposit_sequence), |ctip| {
                            ctip.sequence.checked_add(1).ok_or(JournalError::Arithmetic)
                        })?;
                    if deposit.slot != self.sidechain_slot || deposit.sequence != expected_sequence
                    {
                        return Err(JournalError::DepositSequence);
                    }
                    self.core
                        .monetary
                        .credit_deposit(deposit.id(), deposit.parent_atomic_amount)?;
                    self.core.next_deposit_sequence = deposit
                        .sequence
                        .checked_add(1)
                        .ok_or(JournalError::Arithmetic)?;
                    let previous = event_ctip;
                    let value_parent_atomic =
                        previous.map_or(Ok(deposit.parent_atomic_amount), |ctip| {
                            ctip.value_parent_atomic
                                .checked_add(deposit.parent_atomic_amount)
                                .ok_or(JournalError::Arithmetic)
                        })?;
                    event_ctip = Some(CtipRecord {
                        txid: deposit.outpoint.txid,
                        vout: deposit.outpoint.vout,
                        value_parent_atomic,
                        sequence: deposit.sequence,
                    });
                }
                ParentEventTag::BundleSucceeded | ParentEventTag::BundleFailed => {
                    let decoded = decode_bundle_parent_event(event.tag, &event.payload)?;
                    let m6id = match decoded {
                        DecodedBundleParentEvent::Succeeded { m6id, .. }
                        | DecodedBundleParentEvent::Failed { m6id } => m6id,
                        DecodedBundleParentEvent::Submitted { .. } => {
                            return Err(JournalError::UnauthenticatedOutcome);
                        }
                    };
                    let bundle_id = self
                        .core
                        .monetary
                        .bundle_id_by_m6id(m6id)
                        .ok_or(JournalError::UnauthenticatedOutcome)?;
                    let bundle = self
                        .core
                        .monetary
                        .bundle(&bundle_id)
                        .ok_or(JournalError::BundleEvidence)?
                        .bundle
                        .clone();
                    let ctip_before = event_ctip.ok_or(JournalError::CtipMismatch)?;
                    let outcome = if event.tag == ParentEventTag::BundleSucceeded {
                        BundleOutcome::Succeeded
                    } else {
                        BundleOutcome::Failed
                    };
                    let (ctip_after, successful_transaction) = match decoded {
                        DecodedBundleParentEvent::Succeeded {
                            sequence,
                            transaction,
                            ..
                        } => {
                            let next_value = successful_m6_ctip_value(transaction)
                                .map_err(|_| JournalError::BundleEvidence)?;
                            let next = CtipRecord {
                                txid: transaction_id(transaction),
                                vout: 0,
                                value_parent_atomic: next_value,
                                sequence,
                            };
                            if sequence != ctip_before.sequence.saturating_add(1) {
                                return Err(JournalError::CtipSequence);
                            }
                            authenticate_successful_m6(
                                &bundle.raw_parent_transaction,
                                transaction,
                                ctip_before.value_parent_atomic,
                                next.txid,
                                next.vout,
                                next.value_parent_atomic,
                            )
                            .map_err(|_| JournalError::BundleEvidence)?;
                            event_ctip = Some(next);
                            successful_m6_ctip = Some(next);
                            (next, Some(transaction.to_vec()))
                        }
                        DecodedBundleParentEvent::Failed { .. } => (ctip_before, None),
                        DecodedBundleParentEvent::Submitted { .. } => unreachable!(),
                    };
                    let evidence = self
                        .core
                        .bundle_evidence
                        .get_mut(&key(&bundle_id))
                        .ok_or(JournalError::BundleEvidence)?;
                    if evidence.m6id != m6id
                        || evidence.submitted_at.is_none()
                        || evidence.terminal.is_some()
                    {
                        return Err(JournalError::BundleEvidence);
                    }
                    evidence.terminal = Some(BundleTerminalEvidence {
                        outcome,
                        cursor: event.cursor,
                        ctip_before,
                        ctip_after,
                        successful_transaction,
                    });
                    self.core.monetary.settle_bundle(bundle_id, outcome)?;
                }
                ParentEventTag::BundleSubmitted => {
                    let DecodedBundleParentEvent::Submitted { m6id } =
                        decode_bundle_parent_event(event.tag, &event.payload)?
                    else {
                        return Err(JournalError::BundleEvidence);
                    };
                    let bundle_id = match self.core.monetary.bundle_id_by_m6id(m6id) {
                        Some(bundle_id) => bundle_id,
                        None => {
                            let ctip = event_ctip.ok_or(JournalError::CtipMismatch)?;
                            let selected = self
                                .core
                                .monetary
                                .select_next_bundle(ctip.value_parent_atomic)?
                                .ok_or(JournalError::BundleEvidence)?;
                            if transaction_id(&selected.bundle.raw_parent_transaction) != m6id {
                                return Err(JournalError::BundleEvidence);
                            }
                            self.add_bundle_with_ctip(selected.bundle, ctip.value_parent_atomic)?
                        }
                    };
                    let evidence = self
                        .core
                        .bundle_evidence
                        .get_mut(&key(&bundle_id))
                        .ok_or(JournalError::BundleEvidence)?;
                    if evidence.m6id != m6id
                        || evidence.submitted_at.replace(event.cursor).is_some()
                        || evidence.terminal.is_some()
                    {
                        return Err(JournalError::BundleEvidence);
                    }
                }
                ParentEventTag::BundleExpired | ParentEventTag::BundleReplaced => {
                    return Err(JournalError::UnauthenticatedOutcome);
                }
            }
        }
        if let Some(next) = record.ctip_after {
            if let Some(previous) = self.core.ctip
                && (next.sequence < previous.sequence
                    || (next.sequence == previous.sequence && next != previous))
            {
                return Err(JournalError::CtipSequence);
            }
            self.core.ctip = Some(next);
            if successful_m6_ctip.is_some() && successful_m6_ctip != Some(next) {
                return Err(JournalError::CtipMismatch);
            }
            if let Some(derived) = event_ctip
                && (derived.value_parent_atomic != next.value_parent_atomic
                    || derived.sequence != next.sequence)
            {
                return Err(JournalError::CtipMismatch);
            }
            if self.expected_ctip_value()? != next.value_parent_atomic {
                return Err(JournalError::CtipMismatch);
            }
        }
        if let Some(candidate_hash) = record.bmm_commitment
            && !self.core.candidates.contains_key(&key(&candidate_hash))
        {
            self.core.halted = Some(HaltReason::MissingCandidateData { candidate_hash });
        }
        self.core.parents.push(record);
        Ok(())
    }

    fn add_bundle_with_ctip(
        &mut self,
        bundle: drivechain_types::WithdrawalBundle,
        ctip_value_parent_atomic: u64,
    ) -> Result<Hash32, JournalError> {
        let bundle_id = self
            .core
            .monetary
            .add_bundle(bundle.clone(), ctip_value_parent_atomic)?;
        let m6id = transaction_id(&bundle.raw_parent_transaction);
        if self
            .core
            .bundle_evidence
            .insert(
                key(&bundle_id),
                BundleEvidenceRecord {
                    bundle_id,
                    m6id,
                    broadcast_attempted: false,
                    broadcast_acknowledged: false,
                    submitted_at: None,
                    replaced_by: None,
                    terminal: None,
                },
            )
            .is_some()
        {
            return Err(JournalError::BundleEvidence);
        }
        Ok(bundle_id)
    }

    fn disconnect_parent(&mut self, hash: Hash32) -> Result<(), JournalError> {
        if self.core.parents.last().map(|record| record.hash) != Some(hash) {
            return Err(JournalError::NonTipDisconnect);
        }
        let connect_index = self
            .transitions
            .iter()
            .rposition(|transition| {
                matches!(
                    transition,
                    Transition::ConnectParent { record } if record.hash == hash
                )
            })
            .ok_or(JournalError::NonTipDisconnect)?;
        self.core = Self::rebuild(self.sidechain_slot, &self.transitions[..connect_index])?.core;
        Ok(())
    }

    pub fn verify_ctip(&self) -> Result<(), JournalError> {
        let expected = self.expected_ctip_value()?;
        match self.core.ctip {
            Some(ctip) if ctip.value_parent_atomic == expected => Ok(()),
            None if expected == 0 => Ok(()),
            _ => Err(JournalError::CtipMismatch),
        }
    }

    fn expected_ctip_value(&self) -> Result<u64, JournalError> {
        self.core
            .monetary
            .expected_ctip_value()
            .map_err(JournalError::Monetary)
    }
}

fn key(hash: &Hash32) -> String {
    hex::encode(hash)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum JournalError {
    #[error("unsupported journal version")]
    Version,
    #[error("parent block does not extend the canonical tip")]
    ParentContinuity,
    #[error("parent disconnect does not match the canonical tip")]
    NonTipDisconnect,
    #[error("raw authenticated parent response is missing")]
    MissingRawEvidence,
    #[error("parent event cursor is malformed or discontinuous")]
    EventCursor,
    #[error("deposit slot or sequence is invalid")]
    DepositSequence,
    #[error("candidate is missing, malformed, or does not extend the EVM head")]
    Candidate,
    #[error("candidate lacks an exact canonical BMM commitment")]
    MissingBmmCommitment,
    #[error("system-operation batch does not match its candidate")]
    SystemBatch,
    #[error("withdrawal outcome lacks a matching authenticated parent event")]
    UnauthenticatedOutcome,
    #[error("portal withdrawal batch is empty or not in strict canonical receipt order")]
    WithdrawalBatchOrder,
    #[error("CTIP sequence is non-monotonic")]
    CtipSequence,
    #[error("CTIP value does not match independently reconstructed supply")]
    CtipMismatch,
    #[error("withdrawal bundle evidence is incomplete or contradictory")]
    BundleEvidence,
    #[error("controller is halted")]
    Halted,
    #[error("journal rebuild differs from durable state")]
    RebuildMismatch,
    #[error("canonical encoding rejected: {0}")]
    Encoding(#[from] EncodingError),
    #[error("monetary transition rejected: {0}")]
    Monetary(#[from] MonetaryError),
    #[error("journal arithmetic overflow")]
    Arithmetic,
    #[error("canonical transition batch is empty")]
    EmptyTransitionBatch,
}

#[derive(Debug, Error)]
pub enum JournalStoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported store version")]
    Version,
    #[error("store checksum mismatch")]
    Checksum,
    #[error("manifest identity mismatch")]
    Manifest,
    #[error("journal transition rejected: {0}")]
    Transition(#[from] JournalError),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoreSnapshot {
    version: u16,
    manifest_hash: String,
    generation: u64,
    journal: Journal,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoreEnvelope {
    checksum: String,
    snapshot: StoreSnapshot,
}

pub struct JournalStore {
    path: PathBuf,
    snapshot: StoreSnapshot,
}

impl JournalStore {
    pub fn open(
        path: impl AsRef<Path>,
        manifest_hash: &str,
        sidechain_slot: u8,
    ) -> Result<Self, JournalStoreError> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            let store = Self {
                path,
                snapshot: StoreSnapshot {
                    version: STORE_VERSION,
                    manifest_hash: manifest_hash.to_owned(),
                    generation: 0,
                    journal: Journal::new(sidechain_slot),
                },
            };
            store.persist()?;
            return Ok(store);
        }
        let mut bytes = Vec::new();
        File::open(&path)?.read_to_end(&mut bytes)?;
        let envelope: StoreEnvelope = serde_json::from_slice(&bytes)?;
        if envelope.snapshot.version != STORE_VERSION
            || envelope.snapshot.journal.sidechain_slot != sidechain_slot
        {
            return Err(JournalStoreError::Version);
        }
        if envelope.snapshot.manifest_hash != manifest_hash {
            return Err(JournalStoreError::Manifest);
        }
        let canonical = serde_json::to_vec(&envelope.snapshot)?;
        if hex::encode(Sha256::digest(canonical)) != envelope.checksum {
            return Err(JournalStoreError::Checksum);
        }
        envelope.snapshot.journal.verify_rebuild()?;
        Ok(Self {
            path,
            snapshot: envelope.snapshot,
        })
    }

    pub fn journal(&self) -> &Journal {
        &self.snapshot.journal
    }

    pub fn generation(&self) -> u64 {
        self.snapshot.generation
    }

    /// Returns the generation and controller commitment that would result from
    /// applying `transitions` as one durable canonical operation.
    ///
    /// This does not mutate the store. The canonical database coordinator uses
    /// it to bind its write-ahead record to the exact controller result before
    /// changing the Reth database.
    pub fn preview_batch(
        &self,
        transitions: &[Transition],
    ) -> Result<(u64, Hash32), JournalStoreError> {
        if transitions.is_empty() {
            return Err(JournalError::EmptyTransitionBatch.into());
        }
        let mut journal = self.snapshot.journal.clone();
        for transition in transitions {
            journal.apply(transition.clone())?;
        }
        let generation = self
            .snapshot
            .generation
            .checked_add(1)
            .ok_or(JournalError::Arithmetic)?;
        Ok((generation, journal.commitment()?))
    }

    pub fn apply(&mut self, transition: Transition) -> Result<(), JournalStoreError> {
        self.apply_batch(&[transition])
    }

    /// Applies an ordered transition batch in one checksum-protected store
    /// generation. Validation and durable-write failures restore the exact
    /// in-memory snapshot, so no prefix can become externally observable.
    pub fn apply_batch(&mut self, transitions: &[Transition]) -> Result<(), JournalStoreError> {
        if transitions.is_empty() {
            return Err(JournalError::EmptyTransitionBatch.into());
        }
        let old = self.snapshot.clone();
        let next_generation = self
            .snapshot
            .generation
            .checked_add(1)
            .ok_or(JournalError::Arithmetic)?;
        for transition in transitions {
            if let Err(error) = self.snapshot.journal.apply(transition.clone()) {
                self.snapshot = old;
                return Err(error.into());
            }
        }
        self.snapshot.generation = next_generation;
        if let Err(error) = self.persist() {
            self.snapshot = old;
            return Err(error);
        }
        Ok(())
    }

    /// Persists one canonical block's extracted portal requests in one store
    /// generation. A failed validation or durable write restores the exact
    /// previous snapshot.
    pub fn apply_withdrawal_batch(
        &mut self,
        requests: &[WithdrawalRequest],
    ) -> Result<(), JournalStoreError> {
        let old = self.snapshot.clone();
        let next_generation = self
            .snapshot
            .generation
            .checked_add(1)
            .ok_or(JournalError::Arithmetic)?;
        self.snapshot.journal.apply_withdrawal_batch(requests)?;
        self.snapshot.generation = next_generation;
        if let Err(error) = self.persist() {
            self.snapshot = old;
            return Err(error);
        }
        Ok(())
    }

    pub fn verify_rebuild(&self) -> Result<(), JournalStoreError> {
        self.snapshot.journal.verify_rebuild()?;
        Ok(())
    }

    pub fn rebuild(
        path: impl AsRef<Path>,
        manifest_hash: &str,
        sidechain_slot: u8,
        transitions: &[Transition],
    ) -> Result<Self, JournalStoreError> {
        if path.as_ref().exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "rebuild destination already exists",
            )
            .into());
        }
        let mut store = Self::open(path, manifest_hash, sidechain_slot)?;
        for transition in transitions {
            store.apply(transition.clone())?;
        }
        store.verify_rebuild()?;
        Ok(store)
    }

    fn persist(&self) -> Result<(), JournalStoreError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let canonical = serde_json::to_vec(&self.snapshot)?;
        let envelope = StoreEnvelope {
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
        #[cfg(test)]
        test_pause_at("after_temporary_open");
        file.write_all(&bytes)?;
        #[cfg(test)]
        test_pause_at("after_temporary_write");
        file.sync_all()?;
        #[cfg(test)]
        test_pause_at("after_temporary_sync");
        drop(file);
        fs::rename(&temporary, &self.path)?;
        #[cfg(test)]
        test_pause_at("after_rename");
        File::open(parent)?.sync_all()?;
        #[cfg(test)]
        test_pause_at("after_directory_sync");
        Ok(())
    }
}

#[cfg(test)]
fn test_pause_at(boundary: &str) {
    if std::env::var("EVMD_JOURNAL_KILL_BOUNDARY").as_deref() != Ok(boundary) {
        return;
    }
    let marker = std::env::var("EVMD_JOURNAL_KILL_MARKER")
        .expect("kill-boundary worker requires a marker path");
    fs::write(marker, boundary).expect("write kill-boundary marker");
    loop {
        std::thread::park_timeout(std::time::Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    use super::*;
    use crate::withdrawal_network_policy::construct_network_bundle;
    use drivechain_types::{Cursor, OutPoint, SystemOperation};

    fn deposit_event(parent_hash: Hash32, height: u32, sequence: u64) -> ParentEvent {
        let deposit = Deposit {
            slot: 6,
            sequence,
            outpoint: OutPoint {
                txid: [sequence as u8 + 1; 32],
                vout: 0,
            },
            recipient: [3; 20],
            parent_atomic_amount: 1_000,
        };
        ParentEvent {
            cursor: Cursor {
                parent_height: height,
                parent_hash,
                event_index: 0,
            },
            tag: ParentEventTag::Deposit,
            payload: deposit.encode(),
        }
    }

    fn parent(
        hash: Hash32,
        previous_hash: Hash32,
        height: u32,
        events: Vec<ParentEvent>,
        bmm_commitment: Option<Hash32>,
    ) -> ParentRecord {
        ParentRecord {
            hash,
            previous_hash,
            height,
            timestamp: 1_750_000_000 + u64::from(height),
            cumulative_work: [height as u8; 32],
            bmm_commitment,
            events,
            ctip_after: None,
            raw_enforcer_response: vec![height as u8],
        }
    }

    fn request() -> WithdrawalRequest {
        WithdrawalRequest {
            evm_block_number: 1,
            transaction_index: 0,
            evm_tx_hash: [11; 32],
            evm_log_index: 0,
            requester: [3; 20],
            parent_destination: [vec![0x00, 0x14], vec![0x11; 20]].concat(),
            parent_atomic_amount: 1_000,
            max_parent_fee: 285,
        }
    }

    fn withdrawal_bundle(sequence: u64, requests: Vec<WithdrawalRequest>) -> WithdrawalBundle {
        construct_network_bundle(sequence, requests).unwrap().bundle
    }

    fn submitted_event(
        parent_hash: Hash32,
        height: u32,
        event_index: u32,
        m6id: Hash32,
    ) -> ParentEvent {
        ParentEvent {
            cursor: Cursor {
                parent_height: height,
                parent_hash,
                event_index,
            },
            tag: ParentEventTag::BundleSubmitted,
            payload: m6id.to_vec(),
        }
    }

    fn finalized_m6(blinded: &[u8], ctip_value: u64) -> Vec<u8> {
        assert_eq!(blinded[4], 0, "test bundle must be the legacy blinded form");
        let output_count = blinded[5];
        assert!((2..253).contains(&output_count));
        let fee_script_len = usize::from(blinded[14]);
        let payout_offset = 15 + fee_script_len;
        let mut raw = blinded[..4].to_vec();
        raw.push(1);
        raw.extend_from_slice(&[0x11; 32]);
        raw.extend_from_slice(&0_u32.to_le_bytes());
        raw.push(0);
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(output_count);
        raw.extend_from_slice(&ctip_value.to_le_bytes());
        raw.push(3);
        raw.extend_from_slice(&[0xb4, 0x00, 0x06]);
        raw.extend_from_slice(&blinded[payout_offset..blinded.len() - 4]);
        raw.extend_from_slice(&blinded[blinded.len() - 4..]);
        raw
    }

    fn candidate(parent_anchor: Hash32, batch: &SystemOperationBatch) -> CandidateRecord {
        let sidecar = DrivechainBlockSidecar {
            protocol_version: 2,
            parent_anchor,
            drivechain_root: [9; 32],
            system_operations_root: batch.root().unwrap(),
            withdrawal_root: [8; 32],
            active_m6id: None,
        };
        CandidateRecord {
            hash: sidecar.id().unwrap(),
            parent_evm_hash: [0; 32],
            number: 1,
            parent_anchor,
            sidecar,
        }
    }

    #[test]
    fn authenticated_submission_derives_bundle_and_broadcast_intent_is_exactly_once() {
        let mut producer = Journal::new(6);
        let first_hash = [0x71; 32];
        let mut funding = parent(
            first_hash,
            [0; 32],
            1,
            vec![deposit_event(first_hash, 1, 0)],
            None,
        );
        funding.ctip_after = Some(CtipRecord {
            txid: [1; 32],
            vout: 0,
            value_parent_atomic: 1_000,
            sequence: 0,
        });
        producer
            .apply(Transition::ConnectParent {
                record: funding.clone(),
            })
            .unwrap();
        producer
            .apply(Transition::RequestWithdrawal { request: request() })
            .unwrap();
        let bundle = producer
            .select_next_withdrawal_bundle()
            .unwrap()
            .unwrap()
            .bundle;
        let bundle_id = bundle.id().unwrap();
        let m6id = transaction_id(&bundle.raw_parent_transaction);
        producer
            .apply(Transition::AddBundle {
                bundle: bundle.clone(),
            })
            .unwrap();
        producer
            .apply(Transition::MarkBundleBroadcastAttempt { bundle_id })
            .unwrap();
        producer
            .apply(Transition::MarkBundleBroadcastAcknowledged { bundle_id })
            .unwrap();
        assert!(matches!(
            producer.apply(Transition::MarkBundleBroadcastAttempt { bundle_id }),
            Err(JournalError::BundleEvidence)
        ));

        let submitted_hash = [0x72; 32];
        let mut submitted = parent(
            submitted_hash,
            first_hash,
            2,
            vec![submitted_event(submitted_hash, 2, 0, m6id)],
            None,
        );
        submitted.ctip_after = funding.ctip_after;
        producer
            .apply(Transition::ConnectParent {
                record: submitted.clone(),
            })
            .unwrap();

        let mut verifier = Journal::new(6);
        verifier
            .apply(Transition::ConnectParent { record: funding })
            .unwrap();
        verifier
            .apply(Transition::RequestWithdrawal { request: request() })
            .unwrap();
        verifier
            .apply(Transition::ConnectParent { record: submitted })
            .unwrap();
        let derived = verifier
            .core()
            .bundle_evidence
            .get(&key(&bundle_id))
            .unwrap();
        assert_eq!(derived.m6id, m6id);
        assert_eq!(derived.submitted_at.unwrap().parent_hash, submitted_hash);
        assert!(!derived.broadcast_attempted);
        assert!(!derived.broadcast_acknowledged);
        assert_eq!(
            producer.core().monetary.bundle(&bundle_id).unwrap().bundle,
            verifier.core().monetary.bundle(&bundle_id).unwrap().bundle
        );
    }

    #[test]
    fn complete_mock_flow_reorgs_and_rebuilds_exactly() {
        let mut journal = Journal::new(6);
        let first_hash = [1; 32];
        let mut first_parent = parent(
            first_hash,
            [0; 32],
            1,
            vec![deposit_event(first_hash, 1, 0)],
            None,
        );
        first_parent.ctip_after = Some(CtipRecord {
            txid: [7; 32],
            vout: 0,
            value_parent_atomic: 1_000,
            sequence: 0,
        });
        journal
            .apply(Transition::ConnectParent {
                record: first_parent,
            })
            .unwrap();
        let batch = SystemOperationBatch {
            parent_hash: first_hash,
            operations: vec![SystemOperation::CreditDeposit {
                deposit_id: [7; 32],
                recipient: [3; 20],
                amount_wei: [0; 32],
            }],
        };
        let candidate = candidate(first_hash, &batch);
        journal
            .apply(Transition::RegisterCandidate {
                candidate: candidate.clone(),
            })
            .unwrap();
        journal
            .apply(Transition::RecordSystemBatch {
                candidate_hash: candidate.hash,
                batch,
            })
            .unwrap();
        journal
            .apply(Transition::ConnectParent {
                record: parent([2; 32], first_hash, 2, vec![], Some(candidate.hash)),
            })
            .unwrap();
        journal
            .apply(Transition::Canonicalize {
                candidate_hash: candidate.hash,
            })
            .unwrap();
        let request = request();
        journal
            .apply(Transition::RequestWithdrawal {
                request: request.clone(),
            })
            .unwrap();
        let bundle = withdrawal_bundle(0, vec![request]);
        let m6id = crate::m6::transaction_id(&bundle.raw_parent_transaction);
        let full_transaction = finalized_m6(&bundle.raw_parent_transaction, 0);
        journal
            .apply(Transition::AddBundle {
                bundle: bundle.clone(),
            })
            .unwrap();
        let submitted_parent = [3; 32];
        journal
            .apply(Transition::ConnectParent {
                record: parent(
                    submitted_parent,
                    [2; 32],
                    3,
                    vec![submitted_event(submitted_parent, 3, 0, m6id)],
                    None,
                ),
            })
            .unwrap();
        let outcome_parent = [4; 32];
        let mut success_payload = m6id.to_vec();
        success_payload.extend_from_slice(&1_u64.to_be_bytes());
        success_payload.extend_from_slice(&full_transaction);
        let mut outcome_record = parent(
            outcome_parent,
            submitted_parent,
            4,
            vec![ParentEvent {
                cursor: Cursor {
                    parent_height: 4,
                    parent_hash: outcome_parent,
                    event_index: 0,
                },
                tag: ParentEventTag::BundleSucceeded,
                payload: success_payload,
            }],
            None,
        );
        outcome_record.ctip_after = Some(CtipRecord {
            txid: transaction_id(&full_transaction),
            vout: 0,
            value_parent_atomic: 0,
            sequence: 1,
        });
        journal
            .apply(Transition::ConnectParent {
                record: outcome_record,
            })
            .unwrap();
        assert_eq!(journal.supply().successful_withdrawals, 715);
        journal.verify_rebuild().unwrap();
        journal
            .apply(Transition::DisconnectParent {
                hash: outcome_parent,
                raw_enforcer_response: vec![0xdd],
            })
            .unwrap();
        assert_eq!(journal.supply().successful_withdrawals, 0);
        assert_eq!(journal.supply().pending, 1_000);
        journal.verify_rebuild().unwrap();
    }

    #[test]
    fn malformed_evidence_and_unauthenticated_outcome_fail_closed() {
        let mut journal = Journal::new(6);
        let mut record = parent([1; 32], [0; 32], 1, vec![], None);
        record.raw_enforcer_response.clear();
        assert_eq!(
            journal.apply(Transition::ConnectParent { record }),
            Err(JournalError::MissingRawEvidence)
        );
        let unknown_outcome_parent = [2; 32];
        assert_eq!(
            journal.apply(Transition::ConnectParent {
                record: parent(
                    unknown_outcome_parent,
                    [0; 32],
                    1,
                    vec![ParentEvent {
                        cursor: Cursor {
                            parent_height: 1,
                            parent_hash: unknown_outcome_parent,
                            event_index: 0,
                        },
                        tag: ParentEventTag::BundleSucceeded,
                        payload: [2; 32].to_vec(),
                    }],
                    None,
                ),
            }),
            Err(JournalError::UnauthenticatedOutcome)
        );
    }

    #[test]
    fn replacement_failure_requeues_and_parent_reorg_restores_pre_outcome_state() {
        let mut journal = Journal::new(6);
        let first_hash = [1; 32];
        let mut first_parent = parent(
            first_hash,
            [0; 32],
            1,
            vec![deposit_event(first_hash, 1, 0)],
            None,
        );
        first_parent.ctip_after = Some(CtipRecord {
            txid: [7; 32],
            vout: 0,
            value_parent_atomic: 1_000,
            sequence: 0,
        });
        journal
            .apply(Transition::ConnectParent {
                record: first_parent,
            })
            .unwrap();
        let request = request();
        journal
            .apply(Transition::RequestWithdrawal {
                request: request.clone(),
            })
            .unwrap();
        let old = withdrawal_bundle(0, vec![request.clone()]);
        let old_id = old.id().unwrap();
        journal
            .apply(Transition::AddBundle { bundle: old })
            .unwrap();
        let successor = withdrawal_bundle(1, vec![request]);
        let successor_id = successor.id().unwrap();
        let successor_m6id = crate::m6::transaction_id(&successor.raw_parent_transaction);
        journal
            .apply(Transition::ReplaceBundle {
                old_bundle_id: old_id,
                successor,
            })
            .unwrap();
        assert_eq!(
            journal
                .core()
                .monetary
                .reserved_nonterminal_gross()
                .unwrap(),
            1_000
        );
        assert!(journal.select_next_withdrawal_bundle().unwrap().is_none());
        let submitted_parent = [2; 32];
        journal
            .apply(Transition::ConnectParent {
                record: parent(
                    submitted_parent,
                    first_hash,
                    2,
                    vec![submitted_event(submitted_parent, 2, 0, successor_m6id)],
                    None,
                ),
            })
            .unwrap();
        let outcome_parent = [3; 32];
        let mut outcome_record = parent(
            outcome_parent,
            submitted_parent,
            3,
            vec![ParentEvent {
                cursor: Cursor {
                    parent_height: 3,
                    parent_hash: outcome_parent,
                    event_index: 0,
                },
                tag: ParentEventTag::BundleFailed,
                payload: successor_m6id.to_vec(),
            }],
            None,
        );
        outcome_record.ctip_after = Some(CtipRecord {
            txid: [7; 32],
            vout: 0,
            value_parent_atomic: 1_000,
            sequence: 0,
        });
        journal
            .apply(Transition::ConnectParent {
                record: outcome_record,
            })
            .unwrap();
        assert_eq!(
            journal
                .core()
                .monetary
                .bundle(&successor_id)
                .unwrap()
                .outcome,
            Some(BundleOutcome::Failed)
        );
        journal.verify_ctip().unwrap();
        let requeued = journal.select_next_withdrawal_bundle().unwrap().unwrap();
        assert_eq!(requeued.bundle.sequence, 2);
        assert_eq!(requeued.bundle.requests.len(), 1);
        journal
            .apply(Transition::DisconnectParent {
                hash: outcome_parent,
                raw_enforcer_response: vec![0xdd],
            })
            .unwrap();
        assert_eq!(
            journal
                .core()
                .monetary
                .bundle(&successor_id)
                .unwrap()
                .outcome,
            None
        );
        assert_eq!(
            journal
                .core()
                .monetary
                .reserved_nonterminal_gross()
                .unwrap(),
            1_000
        );
        assert!(journal.select_next_withdrawal_bundle().unwrap().is_none());
        journal.verify_rebuild().unwrap();
    }

    #[test]
    fn withdrawal_safe_halt_blocks_admission_selection_and_reservation() {
        let mut journal = Journal::new(6);
        let parent_hash = [1; 32];
        let mut first_parent = parent(
            parent_hash,
            [0; 32],
            1,
            vec![deposit_event(parent_hash, 1, 0)],
            None,
        );
        first_parent.ctip_after = Some(CtipRecord {
            txid: [7; 32],
            vout: 0,
            value_parent_atomic: 1_000,
            sequence: 0,
        });
        journal
            .apply(Transition::ConnectParent {
                record: first_parent,
            })
            .unwrap();
        journal
            .apply(Transition::Halt {
                reason: HaltReason::WithdrawalInvariant,
            })
            .unwrap();
        let request = request();
        assert_eq!(
            journal.apply(Transition::RequestWithdrawal {
                request: request.clone()
            }),
            Err(JournalError::Halted)
        );
        assert_eq!(
            journal.select_next_withdrawal_bundle(),
            Err(JournalError::Halted)
        );
        assert_eq!(journal.supply().pending, 0);

        journal
            .apply(Transition::Resume {
                cleared: HaltReason::WithdrawalInvariant,
            })
            .unwrap();
        journal
            .apply(Transition::RequestWithdrawal {
                request: request.clone(),
            })
            .unwrap();
        let bundle = journal
            .select_next_withdrawal_bundle()
            .unwrap()
            .unwrap()
            .bundle;
        journal.apply(Transition::AddBundle { bundle }).unwrap();
        assert_eq!(
            journal
                .core()
                .monetary
                .reserved_nonterminal_gross()
                .unwrap(),
            1_000
        );
    }

    #[test]
    fn persistent_restart_and_rebuild_match() {
        let path = std::env::temp_dir().join(format!(
            "evmdc-journal-{}-{}.json",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let _ = fs::remove_file(&path);
        let mut store = JournalStore::open(&path, "manifest-v1", 6).unwrap();
        store
            .apply(Transition::ConnectParent {
                record: parent(
                    [1; 32],
                    [0; 32],
                    1,
                    vec![deposit_event([1; 32], 1, 0)],
                    None,
                ),
            })
            .unwrap();
        let commitment = store.journal().commitment().unwrap();
        let transitions = store.journal().transitions().to_vec();
        drop(store);
        let reopened = JournalStore::open(&path, "manifest-v1", 6).unwrap();
        assert_eq!(reopened.journal().commitment().unwrap(), commitment);
        assert_eq!(reopened.journal().supply().deposits, 1_000);
        assert_eq!(
            reopened.journal().core().parents[0].timestamp,
            1_750_000_001
        );
        reopened.verify_rebuild().unwrap();
        let rebuilt_path = path.with_extension("rebuilt.json");
        let _ = fs::remove_file(&rebuilt_path);
        let rebuilt = JournalStore::rebuild(&rebuilt_path, "manifest-v1", 6, &transitions).unwrap();
        assert_eq!(rebuilt.journal().commitment().unwrap(), commitment);
        drop(rebuilt);
        fs::remove_file(rebuilt_path).unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn portal_withdrawal_batch_is_atomic_and_restart_durable() {
        let path = std::env::temp_dir().join(format!(
            "evmdc-portal-batch-{}-{}.json",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let _ = fs::remove_file(&path);
        let mut first = request();
        first.evm_tx_hash = [0x31; 32];
        let mut second = request();
        second.transaction_index = 1;
        second.evm_tx_hash = [0x32; 32];
        second.evm_log_index = 1;

        let mut store = JournalStore::open(&path, "manifest-v1", 6).unwrap();
        let first_parent_hash = [0x41; 32];
        store
            .apply(Transition::ConnectParent {
                record: parent(
                    first_parent_hash,
                    [0; 32],
                    1,
                    vec![deposit_event(first_parent_hash, 1, 0)],
                    None,
                ),
            })
            .unwrap();
        let second_parent_hash = [0x42; 32];
        store
            .apply(Transition::ConnectParent {
                record: parent(
                    second_parent_hash,
                    first_parent_hash,
                    2,
                    vec![deposit_event(second_parent_hash, 2, 1)],
                    None,
                ),
            })
            .unwrap();
        let before_generation = store.generation();
        let before_transitions = store.journal().transitions().len();
        let before = store.journal().commitment().unwrap();
        assert!(matches!(
            store.apply_withdrawal_batch(&[first.clone(), first.clone()]),
            Err(JournalStoreError::Transition(
                JournalError::WithdrawalBatchOrder
            ))
        ));
        assert_eq!(store.generation(), before_generation);
        assert_eq!(store.journal().commitment().unwrap(), before);
        assert_eq!(store.journal().supply().pending, 0);

        store
            .apply_withdrawal_batch(&[first.clone(), second.clone()])
            .unwrap();
        assert_eq!(store.generation(), before_generation + 1);
        assert_eq!(store.journal().supply().pending, 2_000);
        assert_eq!(store.journal().transitions().len(), before_transitions + 2);
        let commitment = store.journal().commitment().unwrap();
        drop(store);

        let reopened = JournalStore::open(&path, "manifest-v1", 6).unwrap();
        assert_eq!(reopened.generation(), before_generation + 1);
        assert_eq!(reopened.journal().commitment().unwrap(), commitment);
        assert_eq!(reopened.journal().supply().pending, 2_000);
        reopened.verify_rebuild().unwrap();
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn corruption_manifest_mismatch_and_stale_temporary_file_fail_safely() {
        let path = std::env::temp_dir().join(format!(
            "evmdc-journal-safety-{}-{}.json",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let _ = fs::remove_file(&path);
        drop(JournalStore::open(&path, "manifest-v1", 6).unwrap());
        assert!(matches!(
            JournalStore::open(&path, "other-manifest", 6),
            Err(JournalStoreError::Manifest)
        ));
        let stale = path.with_extension("tmp.interrupted");
        fs::write(&stale, b"incomplete").unwrap();
        assert!(JournalStore::open(&path, "manifest-v1", 6).is_ok());
        fs::remove_file(stale).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let position = bytes.len() / 2;
        bytes[position] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(JournalStore::open(&path, "manifest-v1", 6).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn persisted_journal_corruption_sweep_fails_closed() {
        let directory = std::env::temp_dir().join(format!(
            "evmdc-journal-corruption-sweep-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir(&directory).unwrap();
        let pristine_path = directory.join("pristine.json");
        drop(JournalStore::open(&pristine_path, "manifest-v1", 6).unwrap());
        let pristine = fs::read(&pristine_path).unwrap();

        let marker = b"\"checksum\":\"";
        let checksum_start = pristine
            .windows(marker.len())
            .position(|window| window == marker)
            .unwrap()
            + marker.len();
        for offset in checksum_start..checksum_start + 64 {
            let mut mutated = pristine.clone();
            mutated[offset] = if mutated[offset] == b'0' { b'1' } else { b'0' };
            let path = directory.join(format!("checksum-{offset}.json"));
            fs::write(&path, mutated).unwrap();
            assert!(
                JournalStore::open(&path, "manifest-v1", 6).is_err(),
                "accepted checksum mutation at byte {offset}"
            );
        }

        for length in 0..pristine.len() {
            let path = directory.join(format!("truncated-{length}.json"));
            fs::write(&path, &pristine[..length]).unwrap();
            assert!(
                JournalStore::open(&path, "manifest-v1", 6).is_err(),
                "accepted truncation at byte {length}"
            );
        }

        for (name, suffix) in [("nul", b"\0".as_slice()), ("object", b"{}".as_slice())] {
            let path = directory.join(format!("trailing-{name}.json"));
            let mut mutated = pristine.clone();
            mutated.extend_from_slice(suffix);
            fs::write(&path, mutated).unwrap();
            assert!(
                JournalStore::open(&path, "manifest-v1", 6).is_err(),
                "accepted trailing {name} data"
            );
        }
        eprintln!(
            "CORRUPTION_SWEEP checksum_mutations=64 truncations={} trailing_mutations=2",
            pristine.len()
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    #[ignore = "worker invoked by process_kill_at_every_durable_boundary"]
    fn process_kill_worker() {
        let path = std::env::var("EVMD_JOURNAL_KILL_STORE").expect("worker store path");
        let mut store = JournalStore::open(path, "manifest-v1", 6).unwrap();
        store
            .apply(Transition::Halt {
                reason: HaltReason::ParentDisagreement,
            })
            .unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn process_kill_at_every_durable_boundary() {
        let boundaries = [
            ("after_temporary_open", 0),
            ("after_temporary_write", 0),
            ("after_temporary_sync", 0),
            ("after_rename", 1),
            ("after_directory_sync", 1),
        ];
        for (boundary, expected_generation) in boundaries {
            let directory =
                std::env::temp_dir().join(format!("evmdc-kill-{}-{boundary}", std::process::id()));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir(&directory).unwrap();
            let store_path = directory.join("journal.json");
            let marker_path = directory.join("boundary.marker");
            drop(JournalStore::open(&store_path, "manifest-v1", 6).unwrap());

            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "journal::tests::process_kill_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("EVMD_JOURNAL_KILL_STORE", &store_path)
                .env("EVMD_JOURNAL_KILL_BOUNDARY", boundary)
                .env("EVMD_JOURNAL_KILL_MARKER", &marker_path)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();

            let deadline = Instant::now() + Duration::from_secs(20);
            while !marker_path.exists() {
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

            let reopened = JournalStore::open(&store_path, "manifest-v1", 6).unwrap();
            assert_eq!(reopened.generation(), expected_generation, "{boundary}");
            reopened.verify_rebuild().unwrap();
            if expected_generation == 0 {
                assert_eq!(reopened.journal().core().halted, None, "{boundary}");
            } else {
                assert_eq!(
                    reopened.journal().core().halted,
                    Some(HaltReason::ParentDisagreement),
                    "{boundary}"
                );
            }
            drop(reopened);
            fs::remove_dir_all(directory).unwrap();
        }
    }
}
