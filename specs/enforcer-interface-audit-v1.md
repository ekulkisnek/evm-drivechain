# Enforcer Interface Audit for EVM Drivechain V0.1

## Audited sources

- `LayerTwo-Labs/bip300301_enforcer` commit
  `233605dcc13c89be7ed21a1d032b54c5bf1a9fe1`
- `LayerTwo-Labs/cusf_sidechain_proto` commit
  `3ffb810365073d4ced008598398d5a00eed2f2ba`
- The audited enforcer commit's actual submodule commit
  `583965e30d1117df3e92c39fc823ea25efe69528`

These commits are research pins. The production manifest must pin the exact
reviewed releases actually built and deployed.

## Sufficient existing read interfaces

- `GetChainInfo`: network and BIP300 activation/voting constants.
- `GetChainTip`: canonical parent tip as understood by the enforcer.
- `GetBlockHeaderInfo`: hash, predecessor, height, work, and timestamp.
- `GetBlockInfo`: block-scoped BMM commitment and ordered sidechain events.
- `GetBmmHStarCommitment`: commitment lookup with bounded ancestors.
- `GetCtip`: treasury outpoint, value, and sequence number.
- `GetSidechains`: active slot declaration and activation height.
- `GetBlockInfo`: contiguous historical reconciliation by end hash and bounded
  ancestors, including blocks with no sidechain activity.
- `GetTwoWayPegData`: event-bearing blocks only; useful for targeted queries,
  but insufficient to prove a contiguous historical range.
- `SubscribeEvents`: live connect/disconnect notification.

## Sufficient existing submission interfaces

- `CreateBmmCriticalDataTransaction`: slot, bid, target height, candidate hash,
  and previous bytes.
- `BroadcastWithdrawalBundle`: slot and raw parent transaction.
- `CreateDepositTransaction`: user convenience only; it is not a consensus
  input to the EVM controller.

## Required wrapper rules

The v0.1 controller can use the current API without changing mainchain
consensus, provided it implements these fail-closed rules:

1. Call `GetChainInfo`, `GetSidechains`, `GetCtip`, and `GetChainTip` at startup
   and compare every frozen identity and constant with the manifest.
2. Persist `(parent_height, parent_hash, event_index)` locally. The proto stream
   has no durable cursor, so reconnect with bounded `GetBlockInfo` ancestor
   pages from the freshly queried canonical tip until the last durable parent
   hash is reached. `GetTwoWayPegData` filters empty blocks and cannot establish
   continuity.
3. Treat `SubscribeEvents` only as a wake-up mechanism. Never assume it retains
   missed events or proves that no gap occurred.
4. Derive `event_index` from the order in `BlockInfo.events`; reject any response
   whose header chain, event sequence, deposit sequence, or CTIP transition is
   inconsistent.
5. Cross-check the parent node's canonical block hash at each applied height.
   Halt on parent/enforcer disagreement. Independently source cumulative
   chainwork from parent RPC: the audited stock enforcer describes
   `BlockHeaderInfo.work` as total work but currently emits per-block work.
6. On disconnect, require the hash to equal the durable tip, load the stored raw
   connect record, and reverse it. A disconnect containing only a hash is not
   sufficient without the locally stored record.
7. Bound all ancestor/range requests and responses. Continue pagination by
   authenticated hash rather than trusting response length.
8. Wallet RPC responses prove submission only. Canonical inclusion is learned
   again through the validator interface.
   `BroadcastWithdrawalBundle` is the pinned protocol's bundle-registration
   operation: it validates the blinded M6 and stores it for miner voting. The
   commented ordinary-transaction broadcast call is irrelevant because a
   blinded M6 is not an ordinary mempool transaction. Upstream integration
   tests exercise this exact registration through submitted, expired and
   successful terminal events.
9. Decode `SidechainDescription` as a consensus-encoded byte vector before
   hashing it; its `ConsensusHex` value includes a CompactSize length prefix.
10. Store LMDB data on a filesystem with native `mmap` semantics. macOS-to-VM
    9p bind mounts caused repeatable `MDB_BAD_TXN` failures; a Docker/VM-native
    volume or native host path is required.

## Gaps that must be closed before production

The following can be supplied by a versioned compatibility wrapper initially,
but should become explicit APIs before uncapped value:

- semantic API/version and capability negotiation;
- documented history-retention guarantees and pagination;
- an explicit canonical event cursor/root in historical and streaming results;
- transaction/output positions for all event types, or a normative guarantee
  that `BlockInfo.events` is permanent consensus order;
- convenient withdrawal-bundle lookup by M6ID. It is no longer a consensus
  dependency: the sidechain persists deterministic raw bundle bytes, request
  mapping, fee and replacement lineage, then joins them by M6ID to canonical
  submitted/terminal events, the complete successful transaction and CTIP
  snapshots. A lookup remains desirable for independent observability;
- explicit proposal hash/description hash in active-sidechain responses;
- machine-readable distinction between temporary unavailability, unknown data,
  invalid request, and permanent incompatibility.
- a published container whose gRPC surface matches the audited source. The
  observed `latest` image digest
  `sha256:fddb89e1eae6a944bae96e4b62fd12253d5677b083e47fc0478821738d7b4730`
  lacked both sidechain-proposal creation methods, while the pinned source
  commit exposed `CreateSidechainProposal`.

The compatibility wrapper freezes the safety-critical rules above. Persistent
public testnet genesis still requires the separately listed audit, independent
operator and public qualification gates; convenience lookup and structured
errors remain upstream-quality improvements rather than guessed inputs.

## Corrected runtime qualification

Private-regtest qualification found three runtime defects outside the wrapper boundary. The exact
correction set is content-addressed under `patches/`: the wallet RPC must decode canonical
zero-input blinded M6 bytes without treating `00 02` as a SegWit marker/flag; the next CTIP must
always record treasury output zero; and duplicate M6 delivery during block disconnect must be
idempotent rather than terminating the enforcer. With all three corrections, an authenticated
deposit of 200,000 parent atomic units produced a 26,000 payout, 1,000 fee and 173,000 output-zero
CTIP, then reverted to 200,000/sequence 0 and reconsidered to 173,000/sequence 1 without process
exit. The exact lifecycle is frozen in `evidence/withdrawal-live-corrected-enforcer-v1.json`.

These patches do not change parent-chain consensus, but they are production dependencies until an
upstream release contains equivalent reviewed fixes. A stock binary lacking any correction must
fail capability/preflight qualification and must not process production withdrawals.
