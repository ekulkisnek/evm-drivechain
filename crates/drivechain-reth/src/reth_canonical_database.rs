//! Pinned-Reth implementation of the canonical database boundary.

use alloy_consensus::BlockHeader;
use reth_chain_state::ExecutedBlock;
use reth_primitives_traits::NodePrimitives;
use reth_provider::{
    BlockExecutionWriter, BlockHashReader, BlockNumReader, DBProvider, DatabaseProviderFactory,
    HeaderProvider, ProviderFactory, SaveBlocksMode, providers::ProviderNodeTypes,
};
use thiserror::Error;

use crate::canonical_persistence::{
    CanonicalDatabase, CanonicalHead, CanonicalMutation, CanonicalPersistenceError,
};

#[derive(Debug, Error)]
pub enum RethCanonicalDatabaseError {
    #[error("Reth provider error: {0}")]
    Provider(String),
    #[error("staged executed block does not exactly match the canonical import record")]
    StagedBlockMismatch,
    #[error("no executed block is staged for the requested import")]
    MissingStagedBlock,
    #[error("database canonical head is missing or malformed")]
    MissingCanonicalHead,
    #[error("direct database mutation is forbidden on the canonical-tree durable view")]
    DirectMutationForbidden,
}

/// Read-only view of Reth's *persisted* canonical database. Unlike
/// `BlockchainProvider` read APIs, this deliberately bypasses the in-memory
/// canonical overlay. It is the only adapter accepted by
/// `commit_after_external_database`.
pub struct RethDurableCanonicalView<'a, P> {
    provider: &'a P,
}

impl<'a, P> RethDurableCanonicalView<'a, P> {
    pub const fn new(provider: &'a P) -> Self {
        Self { provider }
    }
}

impl<P> CanonicalDatabase for RethDurableCanonicalView<'_, P>
where
    P: DatabaseProviderFactory,
    P::Provider: BlockNumReader + BlockHashReader + HeaderProvider,
    <P::Provider as HeaderProvider>::Header: BlockHeader,
{
    type Error = RethCanonicalDatabaseError;

    fn canonical_head(&self) -> Result<CanonicalHead, Self::Error> {
        let database = self
            .provider
            .database_provider_ro()
            .map_err(provider_error)?;
        let number = database.last_block_number().map_err(provider_error)?;
        let hash = database
            .block_hash(number)
            .map_err(provider_error)?
            .ok_or(RethCanonicalDatabaseError::MissingCanonicalHead)?;
        let header = database
            .header_by_number(number)
            .map_err(provider_error)?
            .ok_or(RethCanonicalDatabaseError::MissingCanonicalHead)?;
        Ok(CanonicalHead {
            hash: hash.0,
            number,
            state_root: header.state_root().0,
            receipts_root: header.receipts_root().0,
        })
    }

    fn apply_canonical_mutation(&mut self, _: &CanonicalMutation) -> Result<(), Self::Error> {
        Err(RethCanonicalDatabaseError::DirectMutationForbidden)
    }
}

/// Owns no Reth resources and never forks Reth. The caller stages the already
/// validated `ExecutedBlock`; this adapter persists it with Reth's full
/// block/state/receipts/trie path, or uses Reth's unwind-specific commit order.
pub struct RethCanonicalDatabase<'a, N: ProviderNodeTypes> {
    factory: &'a ProviderFactory<N>,
    staged: Option<ExecutedBlock<N::Primitives>>,
}

impl<'a, N: ProviderNodeTypes> RethCanonicalDatabase<'a, N> {
    pub const fn new(factory: &'a ProviderFactory<N>) -> Self {
        Self {
            factory,
            staged: None,
        }
    }

    pub fn stage_import(
        &mut self,
        block: ExecutedBlock<N::Primitives>,
    ) -> Result<(), RethCanonicalDatabaseError> {
        if self.staged.is_some() {
            return Err(RethCanonicalDatabaseError::StagedBlockMismatch);
        }
        self.staged = Some(block);
        Ok(())
    }

    fn read_head(&self) -> Result<CanonicalHead, RethCanonicalDatabaseError> {
        let number = self.factory.last_block_number().map_err(provider_error)?;
        let hash = self
            .factory
            .block_hash(number)
            .map_err(provider_error)?
            .ok_or(RethCanonicalDatabaseError::MissingCanonicalHead)?;
        let header = self
            .factory
            .header_by_number(number)
            .map_err(provider_error)?
            .ok_or(RethCanonicalDatabaseError::MissingCanonicalHead)?;
        Ok(CanonicalHead {
            hash: hash.0,
            number,
            state_root: header.state_root().0,
            receipts_root: header.receipts_root().0,
        })
    }
}

impl<N: ProviderNodeTypes + 'static> CanonicalDatabase for RethCanonicalDatabase<'_, N>
where
    N::Primitives: NodePrimitives,
{
    type Error = RethCanonicalDatabaseError;

    fn canonical_head(&self) -> Result<CanonicalHead, Self::Error> {
        self.read_head()
    }

    fn apply_canonical_mutation(
        &mut self,
        mutation: &CanonicalMutation,
    ) -> Result<(), Self::Error> {
        match mutation {
            CanonicalMutation::Import { block } => {
                let staged = self
                    .staged
                    .as_ref()
                    .ok_or(RethCanonicalDatabaseError::MissingStagedBlock)?;
                let recovered = staged.recovered_block();
                if recovered.hash().0 != block.head.hash
                    || recovered.number() != block.head.number
                    || recovered.parent_hash().0 != block.parent_hash
                    || recovered.state_root().0 != block.head.state_root
                    || recovered.receipts_root().0 != block.head.receipts_root
                {
                    return Err(RethCanonicalDatabaseError::StagedBlockMismatch);
                }
                let before = self.read_head()?;
                if before.hash != block.parent_hash
                    || before.number.checked_add(1) != Some(block.head.number)
                {
                    return Err(RethCanonicalDatabaseError::StagedBlockMismatch);
                }
                let provider = self.factory.provider_rw().map_err(provider_error)?;
                provider
                    .save_blocks(vec![staged.clone()], SaveBlocksMode::Full)
                    .map_err(provider_error)?;
                provider.commit().map_err(provider_error)?;
                self.staged = None;
            }
            CanonicalMutation::Unwind { target } => {
                let before = self.read_head()?;
                if target.number >= before.number {
                    return Err(RethCanonicalDatabaseError::StagedBlockMismatch);
                }
                let provider = self.factory.unwind_provider_rw().map_err(provider_error)?;
                provider
                    .remove_block_and_execution_above(target.number)
                    .map_err(provider_error)?;
                provider.commit().map_err(provider_error)?;
            }
        }
        let after = self.read_head()?;
        if after != *mutation.resulting_head() {
            return Err(RethCanonicalDatabaseError::Provider(
                CanonicalPersistenceError::DatabaseMismatch.to_string(),
            ));
        }
        Ok(())
    }
}

fn provider_error(error: impl std::fmt::Display) -> RethCanonicalDatabaseError {
    RethCanonicalDatabaseError::Provider(error.to_string())
}
