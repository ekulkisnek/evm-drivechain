//! Frozen integration contract for Reth's canonical tree.
//!
//! Pinned Reth accepts an already validated [`ExecutedBlock`](reth_chain_state::ExecutedBlock)
//! through its payload-service event path, inserts it with
//! `EngineApiRequest::InsertExecutedBlock`, and makes it canonical only through
//! `ConsensusEngineHandle::fork_choice_updated`. The tree thread then owns the
//! canonical overlay, notification fan-out, and asynchronous persistence.
//!
//! This module contains only the fail-closed cross-store state machine and
//! convergence oracle. The runtime adapter is intentionally left for the next
//! capacity-qualified stage.

use drivechain_types::Hash32;
use thiserror::Error;

use crate::canonical_persistence::CanonicalHead;

pub const CANONICAL_TREE_CONTRACT_VERSION: u16 = 1;
pub const PINNED_RETH_COMMIT: &str = "88505c7fcbfdebfd3b56d88c86b62e950043c6c4";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalIngressV1 {
    BuiltPayloadInsertThenForkchoice,
}

pub const SUPPORTED_CANONICAL_INGRESS: CanonicalIngressV1 =
    CanonicalIngressV1::BuiltPayloadInsertThenForkchoice;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequiredTreeConfigV1 {
    pub persistence_threshold: u64,
    pub memory_block_buffer_target: u64,
    pub always_process_canonical_head: bool,
    pub allow_canonical_ancestor_unwind: bool,
}

/// Persist every canonical Drivechain block and enable an explicit FCU to a
/// known canonical ancestor to produce a real unwind notification.
pub const REQUIRED_TREE_CONFIG_V1: RequiredTreeConfigV1 = RequiredTreeConfigV1 {
    persistence_threshold: 0,
    memory_block_buffer_target: 0,
    always_process_canonical_head: true,
    allow_canonical_ancestor_unwind: true,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CanonicalTransitionPhaseV1 {
    Prepared,
    ExecutedBlockInserted,
    ForkchoiceSubmitted,
    OverlayNotified,
    ForkchoiceAccepted,
    DatabasePersisted,
    ControllerAndSidecarCommitted,
    Complete,
}

pub const CANONICAL_TRANSITION_ORDER_V1: [CanonicalTransitionPhaseV1; 8] = [
    CanonicalTransitionPhaseV1::Prepared,
    CanonicalTransitionPhaseV1::ExecutedBlockInserted,
    CanonicalTransitionPhaseV1::ForkchoiceSubmitted,
    CanonicalTransitionPhaseV1::OverlayNotified,
    CanonicalTransitionPhaseV1::ForkchoiceAccepted,
    CanonicalTransitionPhaseV1::DatabasePersisted,
    CanonicalTransitionPhaseV1::ControllerAndSidecarCommitted,
    CanonicalTransitionPhaseV1::Complete,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalTipV1 {
    pub hash: Hash32,
    pub number: u64,
}

impl From<&CanonicalHead> for CanonicalTipV1 {
    fn from(head: &CanonicalHead) -> Self {
        Self {
            hash: head.hash,
            number: head.number,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryObservationV1 {
    pub before: CanonicalTipV1,
    pub after: CanonicalTipV1,
    pub database: CanonicalTipV1,
    pub overlay: CanonicalTipV1,
    pub controller: CanonicalTipV1,
    pub sidecar: CanonicalTipV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryActionV1 {
    RetryTreeTransition,
    AwaitRethPersistence,
    FinishControllerAndSidecar,
    ClearCrashMarker,
    SafeHalt,
}

/// Classifies the only restart states permitted by the Reth-first write order.
///
/// The overlay may lead the durable database while Reth's persistence service
/// is running. Controller or sidecar state may never lead the database.
pub fn recovery_action_v1(observation: RecoveryObservationV1) -> RecoveryActionV1 {
    let RecoveryObservationV1 {
        before,
        after,
        database,
        overlay,
        controller,
        sidecar,
    } = observation;

    if database == before && overlay == before && controller == before && sidecar == before {
        RecoveryActionV1::RetryTreeTransition
    } else if database == before && overlay == after && controller == before && sidecar == before {
        RecoveryActionV1::AwaitRethPersistence
    } else if database == after && overlay == after && controller == before && sidecar == before {
        RecoveryActionV1::FinishControllerAndSidecar
    } else if database == after && overlay == after && controller == after && sidecar == after {
        RecoveryActionV1::ClearCrashMarker
    } else {
        RecoveryActionV1::SafeHalt
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalConvergenceV1 {
    pub expected: CanonicalHead,
    pub database: CanonicalHead,
    pub provider: CanonicalHead,
    pub rpc: CanonicalHead,
    pub notification: CanonicalTipV1,
    pub persisted: CanonicalTipV1,
    pub txpool: CanonicalTipV1,
    pub controller: CanonicalTipV1,
    pub sidecar: CanonicalTipV1,
    pub expected_controller_generation: u64,
    pub controller_generation: u64,
    pub expected_controller_commitment: Hash32,
    pub controller_commitment: Hash32,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum CanonicalConvergenceError {
    #[error("database/provider/RPC canonical head or roots diverge")]
    CanonicalHead,
    #[error(
        "canonical notification, persisted cursor, txpool, controller, or sidecar tip diverges"
    )]
    ConsumerHead,
    #[error("controller generation or commitment diverges")]
    Controller,
}

/// Final cross-layer oracle. Passing it is necessary before a crash marker can
/// be cleared; a notification by itself is never sufficient because Reth uses
/// a bounded broadcast channel.
pub fn verify_canonical_convergence_v1(
    observation: &CanonicalConvergenceV1,
) -> Result<(), CanonicalConvergenceError> {
    if observation.database != observation.expected
        || observation.provider != observation.expected
        || observation.rpc != observation.expected
    {
        return Err(CanonicalConvergenceError::CanonicalHead);
    }

    let expected_tip = CanonicalTipV1::from(&observation.expected);
    if [
        observation.notification,
        observation.persisted,
        observation.txpool,
        observation.controller,
        observation.sidecar,
    ]
    .into_iter()
    .any(|tip| tip != expected_tip)
    {
        return Err(CanonicalConvergenceError::ConsumerHead);
    }

    if observation.controller_generation != observation.expected_controller_generation
        || observation.controller_commitment != observation.expected_controller_commitment
    {
        return Err(CanonicalConvergenceError::Controller);
    }
    Ok(())
}

const _: () = {
    assert!(CANONICAL_TREE_CONTRACT_VERSION == 1);
    assert!(CANONICAL_TRANSITION_ORDER_V1.len() == 8);
    assert!(REQUIRED_TREE_CONFIG_V1.persistence_threshold == 0);
    assert!(REQUIRED_TREE_CONFIG_V1.memory_block_buffer_target == 0);
};
