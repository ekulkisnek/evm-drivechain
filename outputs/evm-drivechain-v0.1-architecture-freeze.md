# EVM Drivechain v0.1 Architecture Freeze

**Status:** proposed for approval  
**Date:** 21 July 2026  
**Purpose:** freeze the smallest technically credible architecture that can run on testnets, accept real deposits, execute ordinary Ethereum applications, process withdrawals, survive reorganizations, and be independently verified.

## Product definition

Build a new Ethereum-compatible network whose execution rules and developer interfaces stay as close as practical to upstream Ethereum, while BIP300 supplies the two-way peg and BIP301 supplies canonical block selection through blind merged mining.

For v0.1, correctness, inspectability, and upstream compatibility take priority over fast confirmations or novel features.

## Frozen principles

These decisions may not change during v0.1 without reopening this architecture review.

1. **Ethereum execution stays upstream-first.** Use a pinned Reth SDK and REVM release, standard Ethereum accounts, transaction types, EVM fork rules, receipts, logs, EIP-1559 fees, HTTP/WebSocket JSON-RPC, tracing, and a unique EIP-155 chain ID.
2. **Drivechain replaces Ethereum consensus, not Ethereum execution.** A separate Rust Drivechain controller decides which payload is canonical. Drivechain rules do not live in Solidity application code.
3. **The parent node and enforcer remain separate processes.** Operators run their own eCash parent node and BIP300/301 enforcer. The controller consumes a versioned local interface and reconciles all data after reconnecting; it never treats a remote public server as consensus authority.
4. **The enforcer is not a custodian.** It validates and submits Drivechain data but owns no EVM minting key. Consensus verifies that every monetary transition corresponds exactly to authenticated parent history.
5. **One EVM block per successful BMM commitment.** v0.1 has no sequencer, microblocks, proof-of-stake committee, or provisional finality system. Its cadence follows the parent chain.
6. **Every accepted EVM block is fully available and valid.** BMM commits a block hash; it does not prove execution or publish the block. EVM peers must obtain and execute the complete block before accepting it.
7. **Deposits and withdrawal results are consensus-native system operations.** They are not signed with a treasury key, cannot enter the public transaction pool, and cannot be forged by an ordinary contract or transaction.
8. **Parent reorganizations cause deterministic EVM reorganizations.** State is rolled back and replayed from recorded inputs; balances are never patched manually.
9. **All monetary processing is exact and replay-proof.** Deposits, withdrawal requests, bundles, successes, failures, and refunds have canonical identifiers and byte encodings. Duplicates, gaps, reordering, rounding, or mismatched amounts invalidate a block.
10. **The chain tells the truth about security.** BMM anchoring is not Ethereum proof-of-stake finality. BIP300 withdrawals ultimately depend on parent-miner voting and cannot be made proof-enforced without changing the parent chain.
11. **No automatic upstream activation.** Ethereum execution updates are imported, tested, published in a fork manifest, exercised on a devnet, and activated at a predetermined Drivechain height or timestamp.
12. **No mainchain consensus changes are required.** v0.1 uses the existing eCash BIP300/301 implementation and may improve the separately deployed enforcer/interface only where necessary.

## Frozen component architecture

```text
Ethereum wallets, dapps, Foundry, Hardhat
                    |
          HTTP / WebSocket JSON-RPC
                    |
          Reth + REVM execution node
                    |
           local Engine-style API
                    |
       EVM Drivechain consensus controller
             |                    |
     versioned local API       block producer
             |                    |
     BIP300/301 enforcer ------ BMM bid submission
             |
       eCash parent node
             |
       eCash parent network
```

The components may be distributed separately, but v0.1 will provide one package that starts and monitors them together for testnet operators.

### Execution node

The execution node owns EVM state, payload execution, transaction propagation, receipts, logs, RPC, tracing, and storage. It does not interpret raw BIP300 messages or hold parent-wallet credentials.

### Drivechain controller

The controller owns:

- the fixed parent network, sidechain slot, proposal identity, genesis, and chain ID;
- the mapping between parent history and canonical EVM history;
- deterministic parent-event ordering and replay protection;
- EVM payload construction requests and validation;
- BMM candidate lifecycle and fork choice;
- deposit, withdrawal, refund, and reorganization system operations;
- a crash-safe local journal that can be reconstructed from validated chain data.

### Parent node and enforcer

The parent node validates the canonical eCash chain. The locally run enforcer validates BIP300/301 state, CTIP transitions, deposits, BMM commitments, withdrawal votes, and outcomes. The controller must verify network and slot identity at startup and fail closed on disagreement, unavailable history, or unsupported interface versions.

### Block producer

Any operator may build a valid EVM candidate, publish its full data, and bid for its hash through BIP301. The BMM bid is the producer's parent-chain expense; it is not silently deducted from the peg or user withdrawals.

### Withdrawal coordinator

Bundle construction is deterministic and permissionless. Any operator can reproduce and broadcast the same eligible bundle. No coordinator signature authorizes withdrawal value.

## Frozen block and anchoring model

The candidate EVM block is built using already-known parent history. Its Ethereum `extraData` contains a versioned 32-byte `drivechainRoot` committing to:

```text
protocol version
sidechain slot
previous authenticated parent block hash and height
last processed parent-event cursor and event root
pending-withdrawal state root
```

The full canonical metadata is included in the sidechain block body/sidecar and must hash to `drivechainRoot`.

The candidate block hash is then submitted for BMM. A later parent block commits that hash through the canonical BIP301 message. The EVM block cannot contain the hash of that later parent block without creating a circular dependency, so the controller stores the authenticated inclusion edge separately:

```text
EVM block hash -> BMM-committing parent block hash
```

An EVM block becomes canonical only when:

1. its complete data is available;
2. normal Ethereum execution is valid;
3. its Drivechain metadata is valid;
4. its hash has the correct BMM commitment in canonical parent history; and
5. it descends from the current valid EVM head.

The exact header/body encoding, timestamps, parent-event cutoff, and fork-choice tie rules must be frozen as byte-level test vectors before the first persistent testnet genesis.

## Monetary flows

### Deposit

1. A user creates a BIP300 deposit on the parent chain with an EVM recipient.
2. The parent node and enforcer validate it in canonical parent history.
3. The next eligible EVM block includes exactly one system credit for its canonical deposit identifier.
4. Execution emits a standard, indexable receipt and event.
5. A parent reorganization removes the corresponding EVM block and credit through normal state rollback.

### Withdrawal

1. A user calls the immutable system withdrawal contract with a parent-chain destination and an exactly representable amount.
2. The amount becomes unavailable for ordinary spending and the request receives a canonical identifier.
3. Deterministically eligible requests enter a BIP300 withdrawal bundle.
4. The bundle is broadcast and follows normal BIP300 miner voting.
5. A verified success permanently consumes the requests. A verified failure or expiry applies the frozen refund/requeue rule exactly once.

### Denomination

The EVM uses 18-decimal native balances for Ethereum compatibility. If the parent asset has eight decimal places, one parent atomic unit equals `10^10` EVM wei. Deposits mint only multiples of that value; withdrawals that are not exactly representable in parent atomic units are rejected. Ordinary EVM transfers and gas accounting may use individual wei.

## Ethereum compatibility contract

v0.1 targets unchanged operation for:

- Solidity/Vyper bytecode and standard contract deployment;
- EIP-1559 and currently supported Ethereum transaction types;
- ERC-20, ERC-721, and ERC-1155 contracts;
- MetaMask-compatible signing and network configuration;
- Foundry, Hardhat, Remix, ethers, web3, and Alloy;
- HTTP and WebSocket Ethereum JSON-RPC;
- logs, receipts, fee estimation, `eth_call`, debugging, and tracing;
- Blockscout-compatible indexing and source verification.

Ethereum consensus-dependent values require explicit Drivechain definitions. `PREVRANDAO` cannot honestly provide Ethereum validator randomness; v0.1 derives it deterministically from authenticated parent data and documents that applications must not treat it as unbiased randomness. Ethereum beacon-root, validator-withdrawal, and blob-data semantics are not claimed unless separately implemented and tested.

## Required v0.1 operator and user software

- reproducible node package and configuration generator;
- parent/enforcer/controller/Reth health checks and metrics;
- BMM producer command and monitoring;
- deposit command or minimal web interface;
- withdrawal request and status interface;
- faucet for non-pegged test deployments;
- public HTTP/WS RPC;
- block explorer and contract verification;
- documentation for MetaMask, Foundry, Hardhat, deposits, withdrawals, confirmations, and running a full verifying node.

These services make the testnet usable, but none may become a consensus authority.

## Mandatory verification before calling v0.1 complete

1. Pass the applicable Ethereum execution-spec and RPC compatibility tests.
2. Differentially execute representative blocks and contracts against an upstream Ethereum execution implementation.
3. Demonstrate activation, deposit, ordinary transfer, contract deployment, BMM block production, withdrawal request, bundle success, bundle failure/expiry, and refund/requeue end to end.
4. Test duplicate deposits, malformed commitments, wrong slots, replaced proposals, event gaps, replayed events, unauthorized minting, amount rounding, invalid bundles, and unavailable block data.
5. Test parent and EVM reorganizations at every monetary lifecycle stage.
6. Kill and restart every process between every transition and recover the same state root from durable data.
7. Reconstruct native supply, pending withdrawals, and completed withdrawals independently from parent and EVM history.
8. Run at least two independent controller implementations or one implementation plus an executable reference model against identical consensus vectors before handling valuable assets.
9. Complete independent security review of peg accounting, system operations, BMM fork choice, and reorganization behavior.

## Explicitly deferred beyond v0.1

The following may be worthwhile later but are not part of the frozen build:

- fast preconfirmations, microblocks, sequencers, BFT, or proof-of-stake;
- proposer-builder separation, encrypted mempools, MEV auctions, or shared sequencing;
- validity proofs, SP1, proof-carrying withdrawals, or mainchain proof enforcement;
- Elements Confidential Transactions or Confidential Assets inside the EVM;
- Simplicity inside EVM consensus;
- Ethereum-state bridges, cross-chain messaging, intents, or universal wallets;
- canonical external stablecoins, oracle networks, or liquidity incentives;
- account-abstraction bundlers and paymasters beyond ordinary contract compatibility;
- rollup settlement or blob/data-availability extensions;
- protocol-native privacy;
- multiple execution clients;
- state migration from Ethereum or preservation of Ethereum mainnet addresses;
- custom EVM opcodes, precompiles, transaction types, or gas-market experiments;
- governance systems unrelated to the minimum upgrade process.

Deferred features must be evaluated independently. None should be anticipated through speculative hooks in v0.1 consensus.

## Decisions required before testnet genesis

These are configuration/specification freezes, not reasons to redesign the architecture:

- final eCash network and asset denomination;
- BIP300 sidechain slot and exact proposal identity;
- EIP-155 chain ID, genesis hash, network name, symbol, address metadata, and ports;
- pinned Reth/REVM and Ethereum execution-fork versions;
- system contract addresses and exact system-operation encoding;
- parent confirmation policy shown as `safe`;
- withdrawal selection, fee, failure, expiry, and requeue/refund rules;
- `drivechainRoot`, event cursor, block sidecar, and inclusion-edge encodings;
- deterministic timestamp and `PREVRANDAO` derivations;
- maximum EVM block gas, size, and BMM bid defaults.

## Approval test

Approve this freeze if the immediate goal is:

> Launch the cleanest verifiable Ethereum execution environment that faithfully uses the existing eCash BIP300/301 system, proves deposits and withdrawals end to end, and remains easy to update from upstream Ethereum.

Do not approve it if v0.1 must also provide Ethereum-like rapid finality, immediate mass migration, inherited Ethereum liquidity, privacy, or proof-enforced BIP300 withdrawals. Those are different projects and cannot be honestly included without additional design and security assumptions.
