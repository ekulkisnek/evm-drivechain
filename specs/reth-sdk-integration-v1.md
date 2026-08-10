# Reth SDK Integration Freeze V1

This document freezes the implementation boundary for the custom EVM
Drivechain node. It does not authorize production and it does not change the
running slot-6 parent or enforcer.

## Upstream base

Use Reth `v2.2.0` at commit
`88505c7fcbfdebfd3b56d88c86b62e950043c6c4`, never a moving branch or a
container-only approximation. The exact root manifest, lockfile, licenses and
relevant SDK examples are hashed in `reth-sdk-integration-v1.json`. This pin
uses Rust 1.93, REVM 38.0.0, `revm-primitives` 23.0.0 and `alloy-evm` 0.34.0.

Reth remains an upstream dependency. The project composes its public SDK
components and does not patch the Reth repository.

The EVM fork schedule is pinned independently as Prague-at-genesis. Updating
the client must never silently activate a new Ethereum hard fork.

## Component boundary

Start from `EthereumNode` so ordinary accounts, transactions, EVM rules,
txpool, RLPx, receipts, logs, proofs, tracing, HTTP/WS RPC and database
providers retain upstream behavior.

Replace only the components whose semantics are not Ethereum proof-of-stake:

1. A Drivechain payload service asks the controller for an authenticated,
   reconciled `ExecutionPlan`, applies system operations, then executes normal
   txpool transactions.
2. A Drivechain consensus validator validates the parent anchor, sidecar,
   execution plan, block body and resulting roots. It never accepts Ethereum
   beacon fork choice as authority.
3. A BMM fork-choice driver canonicalizes a fully persisted candidate only
   after the stock enforcer proves that exact block hash is committed by the
   canonical parent branch.
4. A sidecar provider stores the complete sidecar and resolved execution input
   by block hash and unwinds it atomically with Reth state.
5. An RPC extension exposes only read-only `drivechain_*` methods publicly.
   Controller and producer methods stay on an authenticated local interface.

An ExEx alone is insufficient because an ExEx observes canonical execution
after the node has chosen it; Drivechain must control payload construction,
validation and fork choice before canonicalization.

## Exact state-transition order

For every candidate:

1. Reconcile parent RPC and the enforcer and refuse production while they
   disagree.
2. Validate the parent anchor, previous sidecar and committed roots.
3. Resolve bundle outcomes into the exact request IDs and wei amounts.
4. Apply successful bundle burns; failed, expired and replaced bundles retain
   escrow for deterministic requeue.
5. Credit authenticated deposits directly in state.
6. Execute ordinary Ethereum transactions under the frozen Prague rules.
7. Extract successful `WithdrawalRequested` logs from the reserved portal,
   verify exact `10^10`-wei representability and add them to the pending index.
8. Verify the pending-withdrawal root and `drivechainRoot`.
9. Persist block, receipts, state, execution plan and sidecar before any BMM
   bid is submitted.

The semantic sender has no private key and no signed system transaction is
admitted to the public txpool. Deposits and settlement operations are
consensus inputs, not privileged JSON-RPC calls.

## Resolved settlement input

The compact consensus batch commits a bundle ID and outcome. That is not
enough by itself to update portal escrow. `ExecutionPlan` therefore carries a
`SettlementResolution` for every committed settlement, containing the exact
pending request IDs and amounts.

The backend must validate all three views before execution:

- resolution bundle ID and outcome exactly match the committed operation;
- each request ID and amount exactly match the backend's canonical pending
  index;
- the resulting pending index exactly matches the sidecar withdrawal root.

This detail is deterministic, persisted and replayable; it is not accepted
from an operator. Until the stock enforcer or another authenticated protocol
source supplies complete bundle membership and replacement history, the
The `complete_bundle_evidence` gate is closed by the authenticated evidence join implemented in the
controller: deterministic sidechain bundle bytes and replacement lineage are persisted by M6ID, and
stock-enforcer submission/terminal events, the full successful parent transaction, and CTIP snapshots
must reproduce those bytes exactly. Missing stock lookup methods remain an observability limitation,
not a reason to infer consensus data.

## Header and finality rules

- `extraData` is the 32-byte metadata-v3 `drivechainRoot`, which commits the
  exact sole active M6ID or an explicit `none` through sidecar version 2.
- `PREVRANDAO` is a deterministic parent-derived value and is not advertised
  as unbiased validator randomness.
- Beacon withdrawals are empty and beacon roots are not claimed unless a
  later network upgrade defines them.
- `latest` means the canonical BMM-accepted EVM head.
- `safe` means the anchor is below the configured parent reorg-risk depth.
- `finalized` is an application label based on parent depth, never Ethereum
  proof-of-stake finality.

Parent disconnects first unwind Reth and sidecars to the prior accepted BMM
edge, then replay authenticated replacement history. A missing block, sidecar,
execution plan or parent proof is a safe halt.

## Resource gate

The first source build and bounded integration suite require 96 GiB free on
T705:

| Use | GiB |
|---|---:|
| Sparse source checkout and Cargo inputs | 6 |
| Release plus test build artifacts | 50 |
| Isolated chain state and logs | 15 |
| Compatibility fixtures | 10 |
| Failed-build, unwind and rollback headroom | 15 |

The guard also requires at least 8 GiB free on the system volume, 30% available
memory, acceptable per-core load and swap use, no competing proof/migration
process, and no protected runtime process consuming more than 50% CPU. It is
read-only and does not stop services or delete data.

## Completion gate

Preparation is complete when pins, interface tests and the resource guard
pass. The Reth gate passes only after the pinned source compiles and tests prove
real REVM state writes, portal extraction, receipts, sidecars, persistence,
BMM canonicalization, unwind/replay and registered RPC behavior. No document
or boolean may substitute for those executable tests.
