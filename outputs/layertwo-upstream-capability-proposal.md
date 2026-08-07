# Minimal LayerTwo Labs capability proposal for an EVM Drivechain

This is pre-PR design material only. It proposes no parent-consensus change and has not been published.

## Existing APIs retained

At the pinned `cusf_sidechain_proto` commit `3ffb810365073d4ced008598398d5a00eed2f2ba`, the EVM controller can already use:

- chain identity/constants, active sidechains, tip and header ancestry;
- historical two-way-peg ranges and connect/disconnect streaming;
- BMM lookup/submission;
- CTIP lookup;
- withdrawal-bundle broadcast.

The controller treats the stream only as a wake-up/evidence source and always reconciles missed history by authenticated hashes.

## Small upstream additions worth proposing

### 1. Protocol and capability negotiation

Add one immutable service-info response containing:

- semantic API major/minor version;
- supported capability identifiers;
- network genesis hash;
- maximum retained historical range;
- normative event-ordering version.

Unknown major versions fail closed. This removes inference from method presence.

### 2. Durable event cursor and response commitment

For every historical and streaming event, return:

- sidechain slot;
- parent height and hash;
- zero-based event index;
- canonical event-encoding version;
- a commitment to the ordered sidechain event list for that parent block.

Disconnect notifications should include the same cursor/root, not only a hash. This makes storage and independent replay unambiguous.

### 3. Complete withdrawal-bundle evidence

Add lookup by slot and M6ID returning:

- raw blinded transaction;
- M6ID and sequence;
- submission parent hash/height;
- exact output/request mapping when available to the protocol;
- fee and CTIP before/after;
- vote history or current vote count plus normative outcome evidence;
- status: submitted, succeeded, failed/expired;
- replacement/predecessor relation if the implementation recognizes one.

If request mapping is sidechain-local rather than parent consensus, mark that field explicitly non-consensus. Raw transaction, M6ID, parent inclusion, CTIP transition, and terminal outcome must remain authenticated parent-derived facts.

### 4. Structured error semantics and pagination

Distinguish:

- unknown block/data;
- pruned history;
- temporary backend unavailability;
- invalid request;
- unsupported capability/version;
- wrong network or slot.

Historical pagination should continue from an authenticated parent hash/cursor and state whether more results exist.

## Changes not requested

- no new parent opcode or consensus rule;
- no federation, signer, sequencer, staking, or proof system;
- no EVM validation in miners or the enforcer;
- no trusted fast-withdrawal authority;
- no requirement that the parent understand EVM transactions or state.

These additions improve auditable integration for every sidechain without coupling the stock enforcer to Ethereum.
