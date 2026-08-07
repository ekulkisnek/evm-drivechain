# EVM Drivechain v0.1 Build, Test, and Production-Readiness Plan

**Status:** implementation plan derived from the v0.1 architecture freeze  
**Date:** 21 July 2026  
**Source of truth:** [`evm-drivechain-v0.1-architecture-freeze.md`](./evm-drivechain-v0.1-architecture-freeze.md)

## Objective

Deliver a public, independently verifiable EVM Drivechain that:

- runs current Ethereum execution semantics through Reth/REVM;
- uses the existing eCash BIP300/301 parent implementation without a mainchain consensus change;
- accepts and reverses deposits correctly;
- produces canonical EVM blocks through BIP301 BMM;
- processes the complete BIP300 withdrawal lifecycle;
- survives parent reorganizations, EVM reorganizations, crashes, and interrupted synchronization;
- supports normal Ethereum wallets, Solidity tools, RPC, tracing, indexing, and contract verification;
- can be reproduced, monitored, upgraded, audited, and independently operated.

Production launch is an outcome of passing the gates below. It is not a date or a claim made when the first node runs.

## Scope control

The architecture freeze is binding. Do not add microblocks, sequencers, staking/BFT, SP1, Simplicity, confidential transactions, intents, bridges, custom opcodes, new precompiles, or experimental MEV mechanisms to v0.1.

Any proposed scope addition requires:

1. a written problem it solves for v0.1;
2. proof that the frozen design cannot solve that problem;
3. compatibility and security analysis;
4. explicit approval to reopen the freeze.

## Deliverable repositories

Use narrow repositories or clearly separated workspace packages so upstream execution code and Drivechain consensus do not become entangled.

```text
evm-drivechain/
  specs/                 normative consensus and encoding specifications
  controller/            Drivechain fork choice, parent sync, event journal
  engine/                thin Reth/REVM integration and system operations
  producer/              payload construction and BMM bidding
  withdrawals/           request selection, deterministic bundle construction
  proto/                 pinned/versioned enforcer and controller interfaces
  reference-model/       small executable consensus/accounting model
  test-vectors/          byte-exact cross-implementation vectors
  e2e/                   process-level and adversarial test harness
  node/                  packaged full-node launcher and configuration
  ops/                   metrics, dashboards, alerts, backup/recovery tools
  explorer/              Blockscout configuration and verification integration
  docs/                  operator, user, developer, and security documentation
```

Pin external repositories and dependencies by exact commit and retain their license and provenance records:

- Reth and REVM;
- LayerTwo Labs enforcer and protocol definitions;
- eCash BIP300/301 parent node;
- Ethereum execution specifications and test fixtures;
- Blockscout and supporting infrastructure.

## Workstream ownership boundaries

| Workstream | Responsible deliverables | Forbidden coupling |
|---|---|---|
| Protocol/specification | Consensus rules, encodings, state machines, fork manifest | No implementation-defined consensus |
| Parent/enforcer integration | Version negotiation, snapshots, event reconciliation, BMM and bundle submission | No EVM state mutation |
| Controller | Parent journal, fork choice, payload scheduling, reorgs | No wallet secrets or public Ethereum RPC |
| Execution | Reth/REVM, system transitions, receipts, RPC | No raw parent-chain consensus parsing |
| Producer | Candidate publication, payload selection, BMM bids | No special authority over validity |
| Withdrawals | Deterministic request/bundle lifecycle | No custody key or discretionary minting |
| Compatibility | Ethereum tests, tools, RPC, tracing, explorer | No consensus exceptions for tooling |
| Security/assurance | Models, fuzzing, audits, supply reconstruction | No feature development during final audit |
| Operations | Packaging, monitoring, recovery, releases | No hidden consensus configuration |

## Phase 0 — Freeze the executable specification

No persistent testnet genesis is permitted until this phase is complete.

### 0.1 Network manifest

Create a canonical, hashed manifest containing:

- parent network genesis and expected BIP300 deployment;
- sidechain slot and exact proposal identity;
- EIP-155 chain ID, network name, symbol, ports, and P2P identity;
- EVM genesis allocation and system contract addresses/code hashes;
- pinned Ethereum execution fork and complete chain specification;
- Reth/REVM and enforcer protocol versions;
- parent atomic-unit to wei conversion;
- confirmation labels and operational thresholds;
- maximum block gas, transaction size, metadata size, and BMM defaults;
- consensus and interface protocol versions.

The node must print the manifest hash at startup and refuse incompatible databases or peers.

### 0.2 Normative state machines

Specify every transition with inputs, preconditions, outputs, errors, and rollback behavior:

- activation and proposal replacement;
- parent connect and disconnect;
- deposit discovery, eligibility, application, duplication, and rollback;
- candidate construction, publication, BMM request, commitment, acceptance, and loss;
- competing BMM candidates and canonical fork choice;
- withdrawal request, cancellation policy if any, selection, bundle construction, voting, replacement, expiry, failure, success, refund/requeue, and rollback;
- interrupted synchronization and recovery;
- unsupported enforcer version or parent disagreement.

### 0.3 Canonical encodings

Freeze byte encodings and domain-separated hashes for:

- event cursors and identifiers;
- deposit identifiers;
- withdrawal request and bundle identifiers;
- parent event batches and roots;
- pending-withdrawal roots;
- `drivechainRoot` metadata;
- block sidecar;
- EVM-block-to-BMM-parent inclusion edge;
- snapshot and database schema identities.

Publish positive and negative vectors. Every decoder must reject trailing bytes, noncanonical integers, unknown required fields, duplicate keys, oversized values, and wrong domains.

### 0.4 Deterministic Ethereum field mappings

Freeze:

- timestamp derivation and monotonicity;
- `PREVRANDAO` derivation and its documented non-random security meaning;
- coinbase/fee-recipient selection;
- gas-limit and EIP-1559 base-fee evolution;
- system-operation order relative to user transactions;
- receipt, log, transaction-root, and system-operation commitment behavior;
- definitions of RPC `latest`, `safe`, and `finalized`.

### 0.5 Enforcer interface contract

Inventory the exact currently available APIs. Add or wrap only what is missing:

- capability/version query;
- authenticated network, slot, activation, and CTIP snapshot;
- historical range reconciliation;
- parent connect/disconnect stream;
- canonically ordered deposits and bundle events;
- exact BMM commitment lookup;
- withdrawal bundle details and status;
- deterministic submission errors.

The controller must persist its own cursor and always reconcile from the last durable parent hash after a reconnect. Streaming alone is never a consensus record.

### Phase 0 exit gate

- All normative documents reviewed line by line.
- Manifest and encoding vectors reproduced by two independent programs.
- No unresolved consensus TODOs.
- Threat model and security claims published.
- Architecture-freeze compliance checklist passes.

## Phase 1 — Build the reference model and test oracle

Build a small, dependency-light executable model before the production controller.

The model consumes a serialized sequence of:

- parent connect/disconnect records;
- deposits;
- BMM commitments;
- EVM candidate summaries;
- withdrawal requests and bundle outcomes.

It outputs:

- canonical EVM head;
- applied deposit set;
- pending and completed withdrawal state;
- supply-accounting totals;
- expected system-operation batch;
- expected `drivechainRoot` and state commitment.

Add property tests for:

- connect followed by disconnect restores identical state;
- replaying the same event is rejected or idempotent exactly as specified;
- event ordering changes the commitment and is rejected;
- total minted value never exceeds authenticated deposits;
- completed withdrawals and refundable withdrawals are mutually exclusive;
- no request is paid or refunded twice;
- serialization round trips canonically;
- restart snapshots produce the same result as replay from genesis.

### Phase 1 exit gate

- Reference model passes all published vectors.
- Model can exhaustively explore bounded deposit/withdrawal/reorg sequences.
- Production implementation is forbidden from importing the model's state-transition code; it is an independent oracle.

## Phase 2 — Build parent/enforcer synchronization

Implement the controller's parent subsystem:

- verify manifest/network/slot/proposal on every startup;
- obtain and verify a snapshot;
- backfill from the last durable cursor;
- apply parent blocks atomically;
- reverse blocks in strict reverse order;
- persist raw canonical event inputs and derived indexes separately;
- rebuild all derived indexes from authenticated history;
- detect parent RPC/enforcer disagreement and halt safely;
- expose sync height, cursor, CTIP, activation, reorg depth, and error metrics.

Do not connect it to balances yet. Compare its state continuously with the reference model.

### Phase 2 tests

- clean sync from genesis/activation;
- checkpoint bootstrap followed by historical verification;
- one-block and deep parent reorgs;
- disconnect/reconnect storms;
- stream gaps and duplicated delivery;
- corrupt local database records;
- wrong network, slot, proposal, or manifest;
- unavailable parent RPC and stale enforcer;
- process kill during every database write boundary;
- deterministic recovery on macOS and Linux.

### Phase 2 exit gate

- Controller and reference model agree for every generated history.
- Database can be deleted and rebuilt to the identical final commitment.
- No remote endpoint is required for consensus correctness.

## Phase 3 — Integrate Reth/REVM execution

Build a custom Reth node through supported SDK extension points. Maintain a patch ledger; every modification to upstream code requires a written reason and upstream-rebase test.

Implement:

- frozen chain specification and genesis;
- Engine-style controller/execution boundary;
- standard transaction pool and EVM payload execution;
- `drivechainRoot` verification and sidecar storage;
- consensus-native system operation execution;
- immutable withdrawal system contract/interface;
- canonical system receipts and logs;
- native supply and pending-withdrawal accounting indexes;
- standard HTTP/WS RPC, debug, trace, fee history, filters, subscriptions, and archive mode;
- P2P propagation of complete candidate blocks and sidecars.

Ordinary signed transactions must be unable to impersonate system operations, call privileged state transitions, or mint native value.

### Phase 3 tests

- applicable Ethereum execution-spec fixtures;
- Ethereum RPC conformance tests;
- REVM/Reth differential execution against upstream fixtures;
- contract deployment and calls from Foundry, Hardhat, Remix, ethers, web3, and Alloy;
- ERC-20/721/1155, CREATE2, proxies, multicalls, Safe contracts, and common precompiles;
- logs, subscriptions, tracing, revert data, fee estimation, access lists, and typed transactions;
- system sender/address collision and privilege attacks;
- malformed/missing sidecars and incorrect roots;
- block gas, metadata, calldata, and receipt boundary conditions;
- state-root equality after rollback and replay.

### Phase 3 exit gate

- All applicable Ethereum execution tests pass or each excluded test has a published consensus-dependent reason.
- No unexplained JSON-RPC incompatibilities.
- Standard tools deploy and interact without custom plugins.
- Upstream Reth can be rebased through the documented process.

## Phase 4 — Implement BMM block production and fork choice

Implement a permissionless producer that:

1. obtains the last authenticated parent state and valid EVM head;
2. requests a payload from Reth;
3. inserts the deterministic system-operation batch;
4. finalizes and publishes the complete candidate plus sidecar;
5. submits the candidate hash and bid through the enforcer;
6. detects the canonical parent commitment;
7. instructs execution to accept the winning valid candidate;
8. safely abandons losing, unavailable, or invalid candidates.

Freeze behavior for:

- multiple bidders;
- duplicate or stale bids;
- commitment to unknown data;
- invalid winning candidates;
- parent blocks with no usable commitment;
- fee-recipient and BMM-bid accounting;
- reorgs that remove or replace commitments.

An unavailable or invalid committed candidate must never become canonical. The chain may stall until a later valid commitment; safety takes priority over liveness.

### Phase 4 exit gate

- Two independent producers compete successfully.
- Non-producing full nodes derive the same canonical head.
- Parent reorgs produce identical EVM rollback across all nodes.
- A malicious producer cannot mint, reorder required parent events, omit data, or force invalid execution.

## Phase 5 — Complete deposits and withdrawals

### Deposits

Implement exact recipient parsing, atomic-unit conversion, confirmation policy, canonical ordering, single application, receipt/log emission, rollback, and independent audit reconstruction.

### Withdrawals

Implement:

- immutable request interface;
- exact parent address encoding and network validation;
- rejection of sub-atomic and overflowing amounts;
- locked/burned balance semantics;
- deterministic request ordering and eligibility;
- bundle size, fee, and dust rules;
- blinded identifier and raw transaction construction;
- broadcast by any coordinator;
- vote/status tracking;
- bundle replacement behavior;
- success, failure, expiry, and requeue/refund transitions;
- parent and EVM rollback at every stage;
- direct reconciliation against CTIP and parent fees.

### Required invariants

After every block and recovery:

```text
authenticated deposits
- successful parent withdrawals
- explicitly accounted parent fees
= liquid EVM supply
+ value unavailable in pending withdrawals
+ explicitly defined protocol-held value
```

No unexplained remainder is permitted.

### Phase 5 exit gate

- Complete deposit-to-withdrawal round trip succeeds without privileged keys.
- Failure, expiry, replacement, reorg, and restart paths are demonstrated.
- Independent audit tool reproduces every unit of supply from raw parent and EVM history.

## Phase 6 — Build usable testnet infrastructure

Ship one reproducible operator package containing:

- pinned parent node and enforcer configuration;
- controller, Reth node, producer, and withdrawal coordinator;
- secure local authentication and least-privilege process accounts;
- health checks, structured logs, metrics, and dashboards;
- configuration validation and manifest display;
- clean shutdown, restart, database migration, and recovery commands.

Deploy non-consensus services:

- at least two geographically and administratively separate public RPC endpoints;
- WebSocket endpoint;
- archive/tracing endpoint;
- Blockscout explorer and source verification;
- status page;
- faucet for valueless environments;
- deposit and withdrawal interface;
- bootnodes and peer-discovery documentation;
- published genesis, manifest, binaries, checksums, containers, and source commits.

### Required documentation

- five-minute wallet and Foundry setup;
- developer migration guide;
- full-node and producer runbooks;
- deposit and withdrawal lifecycle explanation;
- meaning of `latest`, `safe`, and `finalized`;
- BIP300 miner-voting risk disclosure;
- backup, restore, reindex, and disaster-recovery procedures;
- incident-response and security-reporting policy.

## Phase 7 — Testnet progression

### Testnet A: deterministic local network

Purpose: rapid consensus development.

- scripted parent mining;
- forced BMM winners and reorgs;
- synthetic deposits and withdrawal outcomes;
- deterministic seeds and reproducible state roots;
- runs in continuous integration on every change.

Exit only after every core lifecycle and adversarial test is automated.

### Testnet B: private multi-operator network

Purpose: discover distributed-system failures.

- at least three independent full-node operators;
- at least two competing producers;
- network latency, partitions, dropped connections, clock skew, and restarts;
- rolling upgrades and downgrade protection;
- database rebuild from genesis;
- sustained contract/RPC load;
- deliberate parent and sidechain reorganizations.

Exit only after all operators independently agree on state roots and supply.

### Testnet C: public permissionless testnet

Purpose: compatibility, adversarial testing, and operational maturity.

- public binaries and reproducible builds;
- unrestricted nodes, producers, contracts, deposits, and withdrawals;
- bug bounty active;
- published dashboards and known limitations;
- regular forced failure/recovery exercises;
- no resets except for a disclosed consensus-breaking defect.

Exit only after a long-lived, reset-free release candidate demonstrates stable operation and complete accounting under realistic load.

### Release-candidate network

Use final production parameters except valueless or tightly capped peg funds. Freeze features. Accept only correctness, security, compatibility, documentation, and operational fixes.

## Phase 8 — Security assurance

### Threat model

Cover at minimum:

- malicious parent miner or miner majority;
- malicious BMM producer;
- malicious or unavailable enforcer endpoint;
- parent RPC compromise;
- eclipse and partition attacks;
- unavailable sidechain block data;
- deposit replay or recipient substitution;
- unauthorized minting;
- withdrawal duplication, replacement, censorship, or fee manipulation;
- deep reorganizations;
- database corruption and crash consistency;
- manifest/configuration substitution;
- dependency and release-pipeline compromise;
- RPC denial of service and resource exhaustion.

### Automated assurance

- unit and integration tests with branch/condition coverage targets;
- property-based testing of all state machines;
- coverage-guided fuzzing of every decoder and RPC boundary;
- differential tests against the reference model;
- Ethereum execution-spec and RPC tests;
- deterministic simulation with randomized failures;
- sanitizers and concurrency testing;
- dependency vulnerability and license scanning;
- reproducible builds and software bills of materials;
- signed release artifacts and provenance attestations.

### Independent review

Commission separate reviews for:

1. BIP300/301 integration and fork choice;
2. system operations and monetary accounting;
3. withdrawal construction and lifecycle;
4. Reth/REVM integration and Ethereum compatibility;
5. networking, RPC, operations, and release security.

Auditors receive the specifications, reference model, vectors, threat model, and complete test evidence. Freeze consensus code during final review. Resolve every critical/high issue and publish remediation status.

### Bug bounty

Start before public Testnet C. Highest rewards cover unauthorized minting, double withdrawal/refund, consensus split, invalid BMM acceptance, remote code execution, and theft of operator credentials.

## Phase 9 — Production operations

### Network diversity

Before uncapped value:

- multiple independent full-node operators;
- multiple producers and withdrawal coordinators;
- geographically and administratively diverse RPC/bootnodes;
- at least one independent supply/indexing implementation;
- reference model running continuously against live history.

### Monitoring and alerts

Alert on:

- parent/enforcer/controller tip disagreement;
- stalled BMM production;
- parent and EVM reorg depth;
- unavailable committed candidate;
- deposit backlog or duplicate rejection;
- withdrawal age, vote status, replacement, failure, and expiry;
- CTIP versus reconstructed-liability mismatch;
- state-root disagreement between nodes;
- peer-count collapse;
- RPC error/latency/resource saturation;
- binary, manifest, or database-schema mismatch.

### Recovery drills

Practice and document:

- loss of any single service;
- loss of an RPC region;
- parent reorganization;
- corrupted controller or Reth database;
- rebuild from genesis;
- failed software upgrade;
- compromised release key;
- consensus defect requiring operators to halt.

The safe response to uncertain consensus or accounting is to stop producing blocks, preserve evidence, and continue validating known history—not to patch balances or bypass checks.

### Upgrade process

For every Ethereum or Drivechain update:

1. identify upstream changes and consensus impact;
2. update the execution fork manifest and specifications;
3. rebase the thin integration;
4. run all vectors, model comparisons, Ethereum tests, fuzzers, and e2e tests;
5. deploy to local and public testnets;
6. publish hashes, activation point, compatibility notes, and rollback limits;
7. activate only after operator readiness is visible.

Never auto-activate code pulled from an upstream repository.

## Production launch gates

Every item is mandatory unless the launch is explicitly labeled experimental and value-capped.

### Consensus and accounting

- Normative specifications contain no unresolved consensus ambiguity.
- Controller and independent reference model agree over complete release-candidate history.
- All nodes converge across forced parent/EVM reorgs.
- Supply and CTIP reconcile exactly, including fees and pending withdrawals.
- No privileged minting, custody, or withdrawal key exists.

### Ethereum compatibility

- Applicable execution-spec tests pass.
- RPC/tooling compatibility matrix is published and passes.
- Explorer, tracing, contract verification, wallet, and developer workflows operate reliably.
- Every intentional difference from Ethereum is documented.

### BIP300/301 lifecycle

- Activation, BMM, deposit, withdrawal success, failure, expiry, replacement, and reorg paths pass end to end.
- Multiple permissionless producers and coordinators have operated successfully.
- The parent-miner withdrawal assumption is prominently disclosed.

### Security

- Independent audits complete with no unresolved critical/high issues.
- Public bug bounty has run through the release-candidate period.
- Reproducible builds, SBOMs, signed releases, and provenance are available.
- Threat model and incident-response plan are public.

### Operations

- Release candidate has operated without reset for the agreed observation period.
- Independent operators can bootstrap from published instructions and reproduce the same state.
- Monitoring, paging, backup, rebuild, and recovery drills pass.
- Public RPC and explorer have redundancy and measured capacity headroom.

### Governance and release

- Genesis and manifest are publicly reviewed and frozen.
- Upgrade and emergency-halt procedures are documented.
- No undisclosed administrator or mutable consensus parameter exists.
- Initial peg exposure is capped and increased only through published readiness stages.

## Initial value rollout

Even after the production gates pass, increase economic exposure gradually:

1. **Genesis/canary:** no or negligible peg value; validate operations.
2. **Capped beta:** explicit low global/user limits; full withdrawal cycles.
3. **Expanded beta:** increase limits only after reconciled history and incident-free operation.
4. **General availability:** remove artificial caps only after independent operators, audits, bounty, and withdrawal behavior are proven.

This does not change BIP300 consensus. It limits consequences while the new implementation earns operational confidence.

## Critical path

The shortest safe dependency order is:

```text
specification and vectors
        -> reference model
        -> parent/enforcer synchronization
        -> Reth execution and system operations
        -> BMM production and fork choice
        -> full deposits and withdrawals
        -> local adversarial network
        -> private multi-operator network
        -> public testnet and bounty
        -> audits and release candidate
        -> capped production rollout
```

Explorer, documentation, packaging, monitoring, compatibility testing, and security automation begin early and proceed alongside core development, but they cannot bypass a preceding consensus gate.

## Definition of done

v0.1 is production-ready only when an independent operator can, from public source and artifacts:

1. reproduce the binaries;
2. initialize from the frozen manifest;
3. validate parent and EVM history without trusting project servers;
4. reproduce the canonical state root and complete native-supply accounting;
5. deposit, deploy and use ordinary Ethereum contracts, request a withdrawal, and observe its exact BIP300 outcome;
6. recover correctly after disconnection, reorganization, or process failure;
7. verify that every production launch gate has public evidence.

Anything less may be a useful devnet or testnet, but it is not production-ready.
