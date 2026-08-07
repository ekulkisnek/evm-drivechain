# Controller journal v1

## Purpose

The controller journal is the durable consensus boundary between authenticated parent/enforcer history and the future Reth execution backend. Store schema version 2 contains:

- the frozen manifest identity and sidechain slot;
- an append-only ordered transition list;
- the current derived state;
- a checksum over the complete snapshot.

All maps use canonical lowercase displayed-hash keys so JSON encoding is deterministic and rebuildable.

## Atomic transitions

The journal records:

1. canonical parent connect/disconnect with exact raw enforcer response bytes;
2. ordered parent events and durable `(height, hash, event_index)` cursors;
3. authenticated deposits and exact deposit sequence;
4. CTIP outpoint, value, and sequence;
5. EVM candidates, sidecars, system-operation batches, exact BMM commitments, and canonical EVM head;
6. withdrawal requests, bundles, replacements, and authenticated terminal outcomes;
7. fail-closed halt and evidence-backed resume transitions.

A transition is applied to a clone, validated, serialized, checksummed, fsynced to a new file, atomically renamed, and followed by a directory fsync. Any validation or persistence failure retains the prior in-memory and durable state.

## Parent connect

A connect is accepted only when:

- raw authenticated evidence is non-empty;
- hash, predecessor, and height extend the durable parent tip;
- event cursors exactly match the parent and contiguous zero-based event order;
- deposits decode canonically, match the frozen slot, and use the next sequence exactly once;
- known terminal bundle events match the displayed M6ID recomputed from the locally persisted raw bundle transaction;
- CTIP sequence never moves backward and its value equals independently reconstructed locked supply.

A BMM commitment with unavailable candidate data is recorded but sets a durable safe halt. Registering the exact candidate clears only that specific halt.

## Parent disconnect and replay

A disconnect must match the tip and include raw stream evidence. The controller locates the corresponding durable connect boundary and deterministically replays the transition prefix before it, thereby unwinding every later deposit, CTIP update, BMM edge, canonical EVM choice, withdrawal outcome, and system batch associated with the disconnected branch. This keeps durable storage linear rather than storing a full-state copy per parent block.

Rebuild starts with an empty journal for the frozen slot and reapplies every transition. The rebuilt derived state, commitment, and supply snapshot must exactly match the durable snapshot. A new database may be built from exported transitions only into a non-existing destination.

## Withdrawal outcomes

`BundleSucceeded` permanently consumes the gross escrow as payout plus parent fee. `BundleFailed` requeues the exact requests. Both require a parent event whose first 32 payload bytes equal the displayed transaction ID recomputed from the bundle bytes.

The stock enforcer currently reports `Failed` without enough detail to prove a distinct local “expired” classification, and it does not expose complete request mapping or replacement lineage. Consensus accounting therefore uses the authenticated failed/requeue result while retaining the raw event. User-facing expiry classification remains unavailable until normative history/detail semantics are supplied.

## Fail-closed conditions

Identity mismatch, history gaps, parent disagreement, malformed evidence, unknown outcome bundles, unavailable candidate data, CTIP divergence, checksum failure, manifest mismatch, unsupported schema, or rebuild divergence prevent canonical EVM advancement.

`CorruptState` cannot be resumed in place. It requires reconstruction into a new database from authenticated history.
