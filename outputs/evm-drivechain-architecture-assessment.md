# EVM Drivechain Architecture Assessment

**Decision document — 21 July 2026**  
**Target:** an EVM sidechain attached through BIP300/301 to the forthcoming eCash mainchain  
**Portability goal:** redeploy Ethereum applications with minimal code changes; do not clone Ethereum state

## Executive decision

Build the chain, but do **not** revive or incrementally update `LayerTwo-Labs/ethereum-sidechain`.

The recommended design is a new Rust node built from the **Reth SDK**, with standard Ethereum execution/RPC behavior and a small, auditable Drivechain consensus layer. Keep the existing `bip300301_enforcer` as a separate mainchain truth service and communicate with it through versioned Connect/gRPC messages. Implement deposits and withdrawal lifecycle changes as consensus-only system operations—never as transactions signed by a known private key.

The direct answer to the product question is:

> A basic EVM Drivechain would make many Solidity contracts easy to redeploy, but it would not make every Ethereum project easy—or economically rational—to migrate.

Bytecode compatibility solves execution. It does not reproduce Ethereum's assets, liquidity, oracles, governance state, bridges, sequencer/relayer networks, indexers, wallet metadata, or composability. Full ecosystem portability therefore requires two parallel products:

1. a protocol-correct, EVM-equivalent Drivechain; and
2. a migration and infrastructure program that supplies canonical assets, data, liquidity, tooling, and operational reliability.

The chain should launch publicly only when both are credible. If the goal is merely to prove that Solidity contracts can run with ECX as gas, the scope is much smaller and can stop after the devnet phase.

## What Drivechain supplies—and what it does not

BIP300 is the two-way peg. Deposits update a mainchain treasury UTXO and encode a sidechain destination. Withdrawals are aggregated into a bundle; miners vote on its commitment over a long window, and the mainchain releases funds only after the configured threshold. BIP301 is blind merged mining: a sidechain block producer pays for a mainchain commitment to a sidechain block hash, without requiring the mainchain miner to validate the sidechain. Paul Sztorc describes the design as asymmetric: the sidechain is a plugin to the parent chain, main-to-side transfers are relatively quick, and side-to-main transfers are deliberately slow. The current Drivechain site describes a roughly three-month ACK process, while the modern enforcer exposes network-specific maximum-age and threshold values at runtime. Therefore, clients must read parameters from `GetChainInfo`; they must not hard-code a duration. [Drivechain overview](https://drivechain.info/) · [Paul Sztorc's original design](https://www.truthcoin.info/blog/drivechain/) · [current BIP300 specification](https://github.com/LayerTwo-Labs/bip300_bip301_specifications/blob/8a063e6dd8beab02b9c189814e4dbc8e7b07cf55/bip300.md) · [current BIP301 specification](https://github.com/LayerTwo-Labs/bip300_bip301_specifications/blob/8a063e6dd8beab02b9c189814e4dbc8e7b07cf55/bip301.md)

Drivechain gives the EVM chain:

- a parent-chain-denominated asset and peg;
- parent-miner commitments to sidechain blocks;
- an opt-in security domain and independent execution rules;
- a route for sidechain fees to reach mainchain miners.

It does **not** give the EVM chain:

- Ethereum consensus or Ethereum economic finality;
- trustless proof of the sidechain state on the mainchain;
- fast canonical withdrawals;
- ETH, stablecoins, ERC-20 balances, NFTs, or existing contract state;
- Ethereum's validators, builders, relays, or MEV market;
- Chainlink-style data, The Graph deployments, explorers, archive RPC, or bridges;
- Ethereum's users, liquidity, integrations, and network effects.

The peg's security premise must be communicated plainly: miners govern the slow release of the treasury UTXO. Paul explicitly acknowledges that a majority miner coalition can steal sidechain funds; the defense is slow, public voting and aligned incentives, not a validity proof. This is not equivalent to Ethereum L1 security or a validity rollup. [Security discussion](https://www.truthcoin.info/blog/drivechain/#security)

## Repository findings

### The historical EVM prototype

`LayerTwo-Labs/ethereum-sidechain` is useful as a requirements sketch, not as production code. At commit [`71ce43b`](https://github.com/LayerTwo-Labs/ethereum-sidechain/tree/71ce43b5260542bc3bd9ebacfcf72502089c128d):

- it is a fork of geth **1.10.21-unstable**, with Go 1.17-era dependencies, rather than a maintained extension of current geth;
- it changes the Ethereum header by adding `PrevMainBlockHash` and implements a BMM consensus engine inside geth;
- it links Go through C bindings to pinned, old `nchashch/drivechain` Rust libraries;
- deposits are ordinary transactions signed from a treasury address whose private key is the public constant `deadbeef…deadbeef`;
- special rules attempt to prevent ordinary treasury spending, making monetary safety depend on invasive changes spread across miner, transaction-pool, API, and blockchain code;
- custom methods such as `eth_deposit`, `eth_withdraw`, `eth_refund`, and `eth_getUnspentWithdrawals` mix parent-chain wallet operations into the Ethereum RPC namespace;
- source comments admit missing header validation, incomplete consensus checks, a questionable mainchain-anchor assignment, fixed BMM fees, and unconfirmed withdrawals appearing in the unspent set;
- deposit and refund processing is coupled to block assembly, while connect/disconnect calls mutate a second Drivechain database alongside Ethereum state, creating non-atomic crash and reorg failure modes.

The known-key treasury is especially dangerous. A rule that says “this universally known key is valid only in certain contexts” is harder to audit than a system operation with no signature or mempool representation. It also leaks implementation artifacts into receipts and transaction ordering.

### The current LayerTwo stack

The maintained [`bip300301_enforcer`](https://github.com/LayerTwo-Labs/bip300301_enforcer/tree/52dc3d4b9ad82bea30887318186cc3c6ec3c08cf) is a separate Rust service. It validates mainchain BIP300/301 state, follows Bitcoin/eCash through RPC and ZMQ, and exposes Connect/gRPC services. The current [`cusf_sidechain_proto`](https://github.com/LayerTwo-Labs/cusf_sidechain_proto/tree/3ffb810365073d4ced008598398d5a00eed2f2ba) already provides the essential primitives:

- `GetChainInfo` with network, activation height, withdrawal maximum age, and vote threshold;
- `GetBlockInfo` and `GetTwoWayPegData` with BMM commitments, deposits, and withdrawal-bundle events;
- `SubscribeEvents` with explicit parent-block connect/disconnect notifications;
- `GetCtip` for the current treasury outpoint;
- wallet calls for deposit construction, BMM critical-data transactions, and withdrawal-bundle broadcast.

This is the correct process boundary. However, it is not yet a complete production contract for an account-based EVM chain:

- the stream has no durable event sequence/cursor, unlike the sidechain service's `SequenceId` concept;
- reconnection requires range reconciliation and careful local checkpointing;
- deposit identity must remain `(sidechain slot, sequence number, outpoint)`, not merely recipient and amount;
- withdrawal events identify an `M6ID`, but the EVM side also needs a deterministic mapping to the exact withdrawal set and parent transaction;
- the specification still contains a TODO about whether an M6 consumes a deposit sequence number, so sequence semantics must be resolved in the enforcer contract rather than guessed by the EVM node;
- API compatibility/version negotiation and retention guarantees are not declared.

These are pre-mainnet blockers, not reasons to merge the services.

## Recommended architecture

```mermaid
flowchart LR
    U["Users and Ethereum tooling"] -->|"HTTP / WS JSON-RPC"| E["EVM Drivechain node"]
    E --> R["Reth RPC, txpool, P2P, storage"]
    E --> X["REVM execution + system operations"]
    E --> C["Drivechain consensus adapter"]
    C <-->|"versioned Connect/gRPC"| V["BIP300/301 enforcer"]
    V <-->|"RPC + ZMQ"| M["eCash mainchain node"]
    C -->|"M8 BMM request"| W["enforcer wallet / block producer"]
    W --> M
    M -->|"M7 commitment, M5 deposits, M6 events"| V
    I["Explorer, indexer, verifier, oracles"] -->|"standard + documented extensions"| E
```

### Why Reth, not a new geth fork

Reth is production-ready, modular, Rust-native, built around reusable execution, consensus, storage, payload-building, and RPC components, and explicitly targets non-Ethereum EVM chains. It uses REVM and Alloy, which also align with Foundry-heavy Ethereum development. This matches the current LayerTwo Rust stack and permits a chain-specific node to consume upstream crates instead of maintaining a whole-client fork. [Reth repository](https://github.com/paradigmxyz/reth) · [Reth project layout](https://github.com/paradigmxyz/reth/blob/main/docs/repo/layout.md)

Geth remains the compatibility oracle and should run in differential tests. It has the broadest operational history, mature tracing, and can be embedded as a Go library. But its normal Ethereum configuration expects a separate proof-of-stake consensus client, and modifying its core block processing recreates the long-lived fork burden seen in the prototype. [Geth developer documentation](https://geth.ethereum.org/docs/developers) · [Geth as a library](https://geth.ethereum.org/docs/developers/geth-as-a-library)

Reth does carry SDK churn; recent releases document breaking SDK changes. Mitigate that by pinning a release line, minimizing patches, maintaining an upstream-rebase branch, and putting Drivechain logic behind narrow traits. Do not promise multi-client consensus at genesis. Add a second implementation only after the rules and test vectors stabilize.

### Components and ownership

| Component | Owns | Must not own |
|---|---|---|
| eCash mainchain node | Canonical parent blocks and ordinary transaction validation | EVM state |
| BIP300/301 enforcer | M1–M8 parsing/validation, CTIP, deposits, bundle votes/results, parent connect/disconnect journal | EVM balances or contract execution |
| Drivechain consensus adapter | Parent sync cursor, sidechain fork choice, payload scheduling, BMM bidding, enforcer reconciliation | Ethereum JSON-RPC semantics |
| Reth/REVM chain node | EVM state, txpool, block execution, receipts, P2P, standard RPC/tracing | Mainchain wallet secrets |
| Withdrawal coordinator | Deterministic bundle construction and broadcast policy | Authority to mint or bypass consensus |
| Ecosystem services | RPC, explorer, verification, indexers, oracles, bridges, relayers | Consensus-critical accounting |

Run the enforcer and EVM node as separate fault domains. The EVM node may be unavailable when the enforcer is unavailable, but it must never continue building unverifiable blocks from stale parent data.

## Consensus and block format

### Header

Use an Ethereum-compatible execution header plus one chain-specific commitment in a versioned extension:

```text
DrivechainExtensionV1 {
  parent_block_hash: bytes32
  parent_block_height: uint32
  sidechain_slot: uint8
  parent_events_root: bytes32
  withdrawal_root: bytes32
  protocol_version: uint16
}
```

Commit the extension into `extraData` only if its maximum encoded size fits the chosen consensus limit and remains fixed/canonical. Otherwise define a chain-specific header type in the Reth primitives. Do not overload Ethereum fields such as difficulty, mix hash, or withdrawals root with unrelated meanings. Publish exact SSZ/RLP/Keccak vectors before testnet.

Every non-genesis sidechain block must:

1. name exactly one parent-chain block;
2. descend from a sidechain block whose parent anchor is an ancestor of that mainchain block;
3. be the unique sidechain block hash committed for its slot by that parent block's valid M7;
4. commit to the ordered BIP300 event batch applied in the block;
5. execute all system operations before user transactions in canonical order;
6. commit the pending withdrawal set after user execution.

One sidechain block per eCash block is the recommended v1 cadence. It makes fork choice, timestamps, fee adjustment, monitoring, and finality understandable. Faster sub-blocks can be added later only with a separately specified sequencer/consensus mechanism; BMM alone does not decide their ordering.

### Fork choice and finality

The canonical EVM chain is the valid BMM-committed chain anchored to the greatest-work canonical eCash chain. On an eCash reorg, disconnect parent events in reverse order, roll back every EVM block whose anchor is no longer canonical, and replay the replacement branch. Never “patch” balances in place.

Expose three user-facing states:

- **latest:** current BMM-committed sidechain head;
- **safe:** head whose parent anchor has the configured operational confirmation depth;
- **finalized:** use a conservative policy-defined parent depth, clearly labeled as operational finality—not cryptographic or Ethereum proof-of-stake finality.

Do not claim an EVM deposit is final before the containing M5 is in the `safe` parent region. Do not claim a withdrawal is final until the enforcer reports `Succeeded` and the containing M6 is safe. Wallets must show the slow ACK phase separately from ordinary confirmations.

### Deterministic parent event ordering

Within an anchored parent block, order operations as follows:

1. successful withdrawal-bundle events, sorted by their position in the parent block;
2. failed/expired bundle events in enforcer-provided canonical order;
3. deposits sorted by deposit sequence number, with outpoint as a consistency check;
4. no user transaction may execute until all parent operations succeed.

The enforcer—not the EVM node—must supply transaction/output positions or an already ordered list. Hash the complete canonical encoding into `parent_events_root`. Reject duplicate event IDs, gaps, reordered events, invalid slot IDs, or a batch whose starting cursor does not equal the locally committed cursor.

### System operations and monetary invariants

Reserve native system contract `0x0000000000000000000000000000000000000800` at genesis, and define a system transaction type that cannot enter the public txpool or be produced through `eth_sendRawTransaction`. Its sender is semantic (`SYSTEM_ADDRESS`), not derived from ECDSA. Freeze this address in the genesis specification and include a collision check against every enabled and scheduled precompile/system-contract address.

The block executor injects system calls which:

- credit a deposit recipient exactly once;
- mark a withdrawal bundle succeeded and permanently consume its requests;
- reopen or refund requests from a failed/expired bundle according to the published withdrawal policy;
- emit canonical events and receipts so explorers and indexers can observe every monetary transition.

Consensus validates system operations directly against the anchored enforcer event batch. Blocks are invalid if a required operation is absent, extra, duplicated, reordered, rounded, or targets a different address.

Maintain these invariants after every block:

```text
minted_from_deposits
- value_in_successful_withdrawals
- value_burned_as_parent_withdrawal_fees
= circulating_native_supply
+ value_locked_in_pending_withdrawals
+ protocol-held_balance
```

Also reconcile the sum against the enforcer CTIP, accounting explicitly for parent transaction fees. No administrator, contract owner, bridge multisig, or system key may mint native ECX.

### Amounts and gas denomination

Use 18 EVM decimals for compatibility. If eCash retains Bitcoin's eight-decimal atomic ledger, define:

```text
1 ECX = 10^18 wei
1 parent atomic unit = 10^10 wei
```

The symbol and display convention must be confirmed against the final eCash mainchain specification before genesis. Consensus accepts deposits and withdrawal amounts only in multiples of `10^10 wei`; ordinary EVM transfers and gas may use single wei. Withdrawal requests round **never**: reject non-integral parent-unit amounts. This preserves exact peg accounting while keeping Solidity's usual 18-decimal assumptions.

Gas fees are native sidechain value paid to the sidechain block producer. The BMM bid is a separate parent-chain expense. Define a transparent policy for how a producer chooses that bid; do not deduct it implicitly from users' withdrawals or the CTIP.

## Enforcer interface changes required before production

Add a versioned `DrivechainEventService` rather than teaching the EVM node raw M-message rules:

```protobuf
message Cursor { uint64 sequence = 1; bytes parent_block_hash = 2; }

message ParentBatch {
  Cursor previous = 1;
  Cursor current = 2;
  uint32 parent_height = 3;
  repeated OrderedEvent events = 4;
  bytes canonical_events_root = 5;
}

rpc GetCapabilities(...) returns (
  api_semver, protocol_versions, retention_start, network, slot, constants
);
rpc GetSnapshot(...) returns (
  canonical_tip, cursor, ctip, pending_m6ids, activation
);
rpc GetBatches(from_cursor, through_hash) returns (repeated ParentBatch);
rpc SubscribeBatches(from_cursor) returns (stream ConnectOrDisconnect);
rpc GetWithdrawalBundle(m6id) returns (
  blinded_id, raw_transaction, ordered_requests, total, fee, status
);
```

Requirements:

- streams resume from a durable cursor and are at-least-once; consumers are idempotent;
- every disconnect names the exact connected cursor being reversed;
- snapshots and range reads are consistent at a named parent tip;
- capability negotiation fails closed on incompatible major versions;
- servers declare historical retention and return a typed “snapshot required” error;
- all hashes state byte order and algorithm in the schema;
- sidechain addresses are raw 20-byte values for the EVM profile, not unchecked strings;
- bundle contents are available by M6ID, with a canonical ordering and exact atomic-unit totals.

The current API remains useful for devnet, but these additions remove ambiguity and make recovery testable.

## Deposit, withdrawal, refund, and recovery flows

### Deposit

1. Wallet encodes the destination as a 20-byte EVM address and asks the enforcer wallet to create M5.
2. After M5 appears in the canonical parent chain, the enforcer emits a uniquely identified deposit in a connected batch.
3. The next sidechain producer includes that batch and its mandatory system credit.
4. Every node checks slot, cursor, outpoint, sequence, amount, address, and events root.
5. UI reports `parent-seen`, `sidechain-credited`, and `safe` separately.

Duplicate delivery is harmless because the state contract records the deposit ID; a second credit makes the block invalid.

### Withdrawal

1. User calls the system withdrawal contract with a standard parent address, integral atomic-unit amount, and explicit maximum parent fee.
2. Execution burns or escrow-locks the amount immediately and emits `WithdrawalRequested(requestId, …)`.
3. After a deterministic cutoff, the coordinator forms a bundle from requests ordered by `(sidechain block number, transaction index, log index)`.
4. All nodes independently derive the same blinded M6ID and withdrawal root.
5. Coordinator broadcasts M6 through the enforcer wallet; miners vote under BIP300.
6. On `Succeeded`, requests become final and accounting consumes the locked value. On `Failed`, requests return to `Pending` for rebundling by default.

Use rebundling, not automatic user refunds, as the default failure behavior. Provide a separately specified user cancellation path only before a request enters a proposed bundle; this prevents double claims and keeps bundle derivation deterministic.

### Crash recovery

Persist the enforcer cursor, parent hash, sidechain block hash, and state root in the same atomic database commit as the EVM block. On startup:

1. fetch enforcer capabilities and snapshot;
2. compare the local cursor/hash to the canonical parent chain;
3. find the last common cursor;
4. unwind sidechain blocks to that checkpoint;
5. replay authoritative parent batches;
6. enable transaction acceptance and production only after reconciliation.

If the enforcer and node disagree on any committed historical batch, halt and alarm. Availability failure is safer than monetary divergence.

## Ethereum compatibility contract

Track the current Ethereum execution fork from genesis and schedule upgrades by explicit chain governance. Support standard legacy, EIP-2930, EIP-1559, and current blob transaction decoding even if blobs are disabled by chain policy; unsupported types must return standard errors. Publish a unique EIP-155 chain ID before public testnet and register it in common chain registries.

Required public behavior:

- standard HTTP and WebSocket JSON-RPC methods and subscriptions;
- EIP-1559 fee history and estimation;
- standard logs, receipts, bloom filters, contract creation, access lists, `eth_call`, and `eth_estimateGas`;
- geth-compatible `debug_trace*` and common `trace_*` methods on archive infrastructure;
- standard secp256k1 EOAs, ENS-style checksum display, and hardware-wallet signing;
- deterministic CREATE/CREATE2 behavior, current precompiles, and Ethereum execution-spec tests;
- verified source publishing and Sourcify-compatible metadata;
- `safe` and `finalized` block tags with the documented Drivechain semantics above.

Ethereum clients expose a common JSON-RPC surface precisely so applications can work across implementations; matching only EVM opcodes while omitting RPC, receipts, traces, and fee behavior is not ecosystem compatibility. [Ethereum JSON-RPC reference](https://ethereum.org/developers/docs/apis/json-rpc/)

Keep parent-chain functions out of the `eth_*` namespace. Offer `drivechain_*` read methods for deposit status, withdrawal status, anchor data, and finality explanation, plus a separate authenticated operator API for BMM/bundle actions.

## Portability matrix

| Project class | Technical port | What changes | Economic outlook |
|---|---|---|---|
| Stateless Solidity libraries | Configuration-only | Chain ID/RPC and redeployment | Good if users exist |
| ERC-20/721/1155 contracts | Configuration-only | Redeploy; new addresses; seed ownership/state | Good for new assets, weak for mirrored assets without a bridge |
| DAOs and simple dapps | Redeploy + migrate state | Snapshot/governance migration, frontend network config | Plausible if community coordinates |
| Uniswap-style AMM | Redeploy + dependencies | Canonical tokens, initial liquidity, oracle observations, indexer | Technically easy; economically useful only with deep assets/liquidity |
| Safe-style multisig | Redeploy + infrastructure | Singleton/factory deployments, transaction service, wallet network listing | High-priority and feasible |
| Lending markets | Protocol modification | Reliable oracles, liquidation bots, canonical collateral, risk parameters | Unsafe until mature liquidity/oracles exist |
| Oracle-dependent dapps | Dependency replacement | Oracle contracts, feeders, deviation/circuit-breaker policy | Not portable until an oracle network supports the chain |
| Account abstraction wallets | Redeploy + bundler stack | EntryPoint version, bundlers, paymasters, simulation RPC | Feasible but operationally substantial |
| Bridges/omnichain apps | Protocol modification | New endpoint/verifier deployment and explicit security model | Possible; adds security assumptions beyond Drivechain |
| Rollups | Major modification | DA, settlement, forced inclusion, bridge, sequencer, proof verification | EVM alone provides none of these |
| Liquid staking/restaking | Usually unsuitable | There is no Ethereum validator/staking state; design a different underlying asset | Not a direct port |
| Mainnet-state-dependent apps | State migration or bridge | Existing addresses, balances, positions, governance, message verification | Impractical under the stated no-state-clone goal |

“Same bytecode” also does not mean “same address.” CREATE deployments depend on deployer and nonce; CREATE2 depends on factory address, salt, and init code. Preserve widely expected factory addresses only through an audited deterministic-genesis deployment plan—not arbitrary state injection after launch.

## What would make projects better off switching

The strongest credible proposition is not “Ethereum, but on Drivechain.” It is:

- ECX is the native gas and application money, without a wrapped parent asset;
- users get a single opt-in EVM environment tied to eCash's monetary base;
- lower fees and simpler base-layer execution are possible;
- chain governance can prioritize application needs without changing the conservative parent chain;
- parent miners can earn BMM fees.

For a project to be better off, those benefits must exceed:

- the long and miner-governed canonical exit;
- loss of Ethereum's native assets and synchronous composability;
- fragmented liquidity and duplicated governance/state;
- smaller security review and operator sets;
- weaker wallet, oracle, explorer, RPC, and bridge coverage;
- the cost and risk of maintaining deployments on another chain.

Consequently, target projects whose product genuinely benefits from ECX-native settlement or eCash users. Do not lead with protocols whose moat is Ethereum liquidity or Ethereum validator state. A deployment grant can buy code migration; it cannot manufacture durable demand or safe collateral liquidity.

## Infrastructure required for “full ecosystem portability”

Before soliciting serious migrations, provide:

- two independent public RPC operators plus an archive/tracing operator;
- block explorer, transaction debugger, source verification, and Sourcify integration;
- Safe-compatible multisig contracts and transaction service;
- Foundry, Hardhat, Remix, ethers, viem, and web3.py smoke-tested templates;
- MetaMask and WalletConnect metadata, hardware-wallet verification, faucet, and chain registry entries;
- canonical WECX (wrapped native ECX) and a published policy for bridged assets;
- at least one production oracle network with transparent fallback/circuit breakers;
- subgraph-compatible indexing or a documented replacement, plus ETL access;
- bridge/message infrastructure only after an explicit independent security assessment;
- incident response, status page, snapshots, backups, metrics, and upgrade runbooks;
- a liquidity program with measurable depth/slippage targets rather than TVL-only goals.

Never label an externally bridged stablecoin “canonical” without issuer participation or an unambiguous governance and redemption policy.

## Delivery roadmap and gates

### Phase 0 — freeze the protocol contract

Deliver the versioned event API, resolve the M5/M6 sequence TODO, specify block/header encoding, system operations, withdrawal state machine, denominations, fork choice, and deterministic test vectors.

**Exit gate:** two independent implementations reproduce identical event roots, M6IDs, and monetary accounting for golden vectors.

### Phase 1 — protocol-correct devnet

Build the Reth-based node, enforcer adapter, one-block-per-parent BMM producer, system contract, deposit/withdrawal coordinator, and deterministic reorg recovery.

**Exit gate:** a 30-day automated regtest run survives randomized parent/sidechain reorgs, restarts, dropped streams, duplicates, and bundle success/failure with zero supply divergence.

### Phase 2 — EVM equivalence

Enable current fork rules, standard RPC/WS/tracing, P2P, fee market, developer tooling, contract verification, and execution-spec conformance. Differentially execute blocks against geth-compatible reference behavior where chain rules overlap.

**Exit gate:** all applicable Ethereum execution tests pass; the documented RPC compatibility suite is green across Foundry, Hardhat, ethers, viem, web3.py, MetaMask, Safe, and the chosen explorer.

### Phase 3 — public testnet

Run independent producers and RPCs; deploy WECX, multisig, explorer, indexers, faucets, and representative applications. Conduct load, denial-of-service, corrupted-database, and upgrade rehearsals.

**Exit gate:** 90 days without an accounting fault or unrecovered consensus split; all critical alerts and recovery runbooks exercised.

### Phase 4 — security and ecosystem readiness

Commission separate audits of consensus/system operations, enforcer boundary, withdrawal construction, and public RPC exposure. Launch bug bounty. Add issuer-backed assets/oracles only through their own reviews.

**Exit gate:** no unresolved critical/high findings; at least two independent node operators, two RPC operators, one archive provider, safe multisig operations, reliable oracle coverage, and quantified launch liquidity.

### Phase 5 — production

Activate the sidechain slot only after binaries and genesis are reproducible, chain ID and addresses are frozen, monitoring is live, and emergency communications are rehearsed.

**Do not launch** merely because contracts deploy or deposits work.

## Validation plan

### Consensus and accounting

- first deposit, sequential deposits, same-block deposits, duplicate delivery, missing sequence, malformed address, wrong slot, and maximum values;
- exact `10^10 wei` conversion, sub-atomic withdrawal rejection, overflow, fee bounds, and total-supply reconciliation;
- withdrawal creation, cutoff boundary, deterministic ordering, M6ID derivation, success, expiry, rebundling, and attempted double inclusion;
- valid/invalid M7/M8 pairs, wrong parent anchor, competing sidechain blocks, missing commitment, and stale BMM request;
- parent reorg before credit, after credit, during bundle voting, and after apparent success;
- sidechain reorg containing deposits, pending withdrawals, failed bundles, contract state, and fee payments;
- crash between event receipt/execution/database commit, corrupted cursor, pruned enforcer history, and enforcer rollback;
- unauthorized system transaction, forged sender, extra mint, omitted mandatory operation, altered ordering, and mismatched events root.

### EVM and RPC

- applicable Ethereum execution-spec/general-state/blockchain tests for every enabled fork;
- transaction type, signature, CREATE/CREATE2, precompile, gas accounting, base-fee, logs/bloom, receipt, and revert parity;
- JSON-RPC schema and error compatibility, subscriptions across reorgs, fee history, estimate gas, filters, proofs, archive reads, and geth-style traces;
- representative ERC-20/721/1155, Uniswap, Safe, oracle consumer, ERC-4337, and bridge-adapter deployments;
- sustained load, large log ranges, tracing abuse, txpool spam, peer eclipse simulation, and RPC rate limits.

### Operational acceptance

- reproducible genesis and binaries;
- restore from snapshot and full replay to identical state root;
- rolling upgrade with no fork, incompatible-version fail-closed behavior, rollback rehearsal;
- supply/CTIP invariant dashboard, parent/sidechain tip lag, cursor lag, BMM acceptance, bundle age/votes, reorg depth, and RPC correctness alerts.

## Principal risks and mitigations

| Risk | Consequence | Mitigation / launch condition |
|---|---|---|
| Miner-approved invalid withdrawal | Loss of peg funds | Honest monitoring, long visible vote window, alarms, fast-withdraw risk limits; disclose that this is not cryptographically eliminated |
| Enforcer/API ambiguity | Consensus split or inflation | Versioned ordered journal, golden vectors, two implementations, fail closed |
| Single client | Correlated consensus bug | Small chain-specific surface, differential tests, later second client |
| Reth SDK churn | Upgrade burden | Pin releases, upstream-rebase CI, isolate traits, scheduled fork upgrades |
| Parent reorg coupling | EVM reorg and reverted deposits | Explicit anchor fork choice, safe/finalized policy, wallet UX |
| Withdrawal latency | Poor UX and capital efficiency | Honest status UX and independently risk-priced fast-withdrawal market; never hide the canonical delay |
| Liquidity/oracle bootstrapping | Unsafe DeFi | Launch gates based on depth, oracle quality, liquidator readiness |
| ECX/wei confusion | Lost or inflated value | Exact conversion invariant, reject rounding, denomination vectors and UI tests |
| Bridge proliferation | Imported trust and exploits | Prefer ECX-native apps; approve bridges only with explicit security labeling |

## Final go/no-go criteria

**Go for implementation now** if the goal is to create an ECX-native EVM environment and the organization will fund protocol engineering, security review, and ecosystem operations as separate workstreams.

**Do not claim universal Ethereum portability** until the infrastructure checklist and compatibility suite are complete.

**Do not activate production** if any of the following remains true:

- BIP300 event sequencing or M6 semantics are unresolved;
- deposits/withdrawals can mutate EVM and enforcer state non-atomically;
- any known-key treasury or administrative native mint path exists;
- parent reorg recovery has not passed adversarial soak tests;
- supply cannot be mechanically reconciled with deposits, successful withdrawals, fees, and CTIP;
- applicable Ethereum execution tests or critical RPC/tooling tests fail;
- only one public operator controls production, RPC, and monitoring;
- critical/high audit findings remain open;
- users cannot clearly distinguish latest, safe, canonical-withdrawal-pending, and withdrawal-complete states.

## Bottom line

Paul Sztorc's “every feature of every coin” vision is credible at the level of **permission to build heterogeneous sidechains**. It should not be interpreted as automatic ecosystem replication. BIP300/301 can give eCash an EVM sidechain and a native two-way peg. A modern Reth-based implementation can make most ordinary Solidity code feel familiar. But only assets, integrations, operators, liquidity, data services, and user demand can make projects better off moving.

The best implementation is therefore not a “basic Paul LayerTwo EVM Drivechain” with a newer compiler. It is a clean modern chain with a narrow enforcer boundary, consensus-native peg accounting, rigorous reorg recovery, Ethereum-equivalent developer surfaces, and an explicit ecosystem launch program. Anything less is a useful EVM demo, not a credible Ethereum migration destination.

## Primary sources reviewed

- [eCash hard-fork overview](https://ecash.com/)
- [eCash blog](https://ecash.com/blog/)
- [Drivechain BIP300/301 overview](https://drivechain.info/)
- [Paul Sztorc, “Drivechain — The Simple Two Way Peg”](https://www.truthcoin.info/blog/drivechain/)
- [LayerTwo Labs BIP300 specification](https://github.com/LayerTwo-Labs/bip300_bip301_specifications/blob/8a063e6dd8beab02b9c189814e4dbc8e7b07cf55/bip300.md)
- [LayerTwo Labs BIP301 specification](https://github.com/LayerTwo-Labs/bip300_bip301_specifications/blob/8a063e6dd8beab02b9c189814e4dbc8e7b07cf55/bip301.md)
- [LayerTwo Labs enforcer](https://github.com/LayerTwo-Labs/bip300301_enforcer/tree/52dc3d4b9ad82bea30887318186cc3c6ec3c08cf)
- [LayerTwo Labs CUSF protocol definitions](https://github.com/LayerTwo-Labs/cusf_sidechain_proto/tree/3ffb810365073d4ced008598398d5a00eed2f2ba)
- [LayerTwo Labs historical Ethereum sidechain](https://github.com/LayerTwo-Labs/ethereum-sidechain/tree/71ce43b5260542bc3bd9ebacfcf72502089c128d)
- [LayerTwo Labs patched mainchain](https://github.com/LayerTwo-Labs/bitcoin-patched/tree/8ca66e015bd3a77ac9dc25e940f59428ddfec280)
- [Reth](https://github.com/paradigmxyz/reth)
- [go-ethereum developer documentation](https://geth.ethereum.org/docs/developers)
- [Ethereum JSON-RPC reference](https://ethereum.org/developers/docs/apis/json-rpc/)
