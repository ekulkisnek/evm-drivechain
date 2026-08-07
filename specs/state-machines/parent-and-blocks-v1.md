# Parent Synchronization and BMM State Machine V1

## Safety state

The controller persists the manifest hash, last authenticated parent hash and
height, event cursor, canonical EVM head, and the EVM-to-BMM inclusion edges in
one versioned journal. Derived indexes are disposable and reconstructable.

## Parent connect

Preconditions:

1. the parent block is validated and canonical according to the locally run
   parent node and enforcer;
2. its predecessor equals the durable parent tip;
3. its network, active proposal, and sidechain slot equal the manifest;
4. its event batch starts at the durable cursor and is canonically ordered.

Transition: authenticate all events, store raw inputs, advance the cursor and
parent tip in one atomic durable commit. Monetary changes occur only in a later
BMM-committed EVM block.

## Parent disconnect

The disconnected block must equal the durable parent tip. Reverse derived state
in strict reverse event order, remove BMM inclusion edges created by the block,
and roll back every affected EVM block through normal execution-state rollback.
Commit the predecessor tip and cursor atomically. Any missing reversal input is
a fatal database error; never infer or patch balances.

## Candidate and BMM

1. Build a complete EVM candidate from the last authenticated parent state.
2. Publish candidate block and sidecar before or with the BMM request.
3. Submit its EVM block hash for the configured slot.
4. A parent successor may commit one winning hash according to BIP301.
5. Accept only if full data is available, the EVM payload and metadata validate,
   and the parent commitment is canonical.
6. Store the inclusion edge outside the candidate header because including the
   future committing parent hash would be circular.

An unknown, unavailable, or invalid winning hash is ignored for EVM fork choice.
The chain stalls safely until a later parent block commits a valid descendant.

## Fork choice

The canonical EVM chain is the longest valid descendant sequence selected by
successive canonical parent BMM commitments. Parent cumulative-work fork choice
is owned by the parent node. There is no sidechain weight, sequencer vote, or
operator override in v0.1.

