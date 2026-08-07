# EVM Drivechain

**Reth-based BIP300/301 EVM sidechain** — slot **6**, EIP-155 chain ID **1337** (`0x539`).

A modern EVM path for Drivechain: pinned [Reth](https://github.com/paradigmxyz/reth), stock LayerTwo Labs parent/enforcer, fail-closed identity, loopback-by-default RPC.

| | |
|---|---|
| **Sidechain slot** | `6` |
| **Chain ID** | `1337` / `0x539` |
| **Wei per parent atomic** | `10^10` |
| **Withdrawal portal** | `0x0000000000000000000000000000000000000800` |
| **`production_authorized`** | **`false`** (hard-coded; no mainnet value) |
| **Treasury key** | **none** (rejects EthSide deadbeef treasury model) |

> **Not a production mainnet.** Release gates intentionally fail until every software and external gate has evidence. Do not deposit real value.

---

## What’s in this repo

```
crates/           Rust workspace (node, controller, adapter, engine, RPC, types)
infra/            Docker Compose: public SIGNET peer + private regtest E2E
manifests/        Frozen identity, genesis, assembled-node configs, proposal JSON
scripts/          Identity checks, activation helpers, audits, tests
ops/              Operator runbook
work/upstream-*   Pinned Reth + CUSF protos (build-time)
e2e/              Hardhat / Foundry compatibility harnesses
evidence/         Attach-safe summaries only (no runtime dumps)
specs/ test-vectors/ outputs/   Architecture notes and frozen specs
```

---

## Quick start

### Prerequisites

- Rust toolchain (`rust-version` in root `Cargo.toml`, currently **1.93**)
- `protoc` (and `PROTOC_INCLUDE` if needed)
- Docker (for parent + enforcer)

### Identity check (must pass)

```bash
python3 scripts/check_ethside_identity.py
```

### Public SIGNET connectivity (parent + enforcer)

```bash
export EVMD_RUNTIME_ROOT=./runtime/evmdc-signet
mkdir -p "$EVMD_RUNTIME_ROOT"/{parent,enforcer}
docker compose -f infra/compose.drivechain-drynet.yml up -d
```

Host ports publish **loopback only** (`127.0.0.1`). Local-dev RPC password is the documented placeholder `evmdc-local-only`.

### Private regtest E2E (mineable slot 6)

```bash
export EVMD_LOCAL_RUNTIME_ROOT=./runtime/evmdc-regtest
mkdir -p "$EVMD_LOCAL_RUNTIME_ROOT"/{parent,enforcer}
docker compose -f infra/compose.drivechain-local-regtest.yml up -d
export EVMD_ENFORCER_GRPC_ADDR=127.0.0.1:61051
export EVMD_CONFIRM_DISPOSABLE_SLOT6=YES
sh scripts/activate_slot6.sh
```

### Build the node

```bash
cargo build -p drivechain-reth --release --bin evmdc-node
# Point volumes under ./runtime/… in an assembled-node manifest, then:
# ./target/release/evmdc-node manifests/assembled-node-regtest-slot6.json
```

Full operator detail: [`ops/OPERATOR-RUNBOOK-DRYNET-FORK.md`](ops/OPERATOR-RUNBOOK-DRYNET-FORK.md).

---

## Security posture

- **`PRODUCTION_AUTHORIZED = false`** in the daemon; production mode config is rejected.
- Public RPC / WS / metrics / parent / enforcer endpoints must be **loopback** at open.
- Compose host publishes are **`127.0.0.1`** (container-internal `0.0.0.0` binds stay on the Docker network).
- No treasury private key; no mainnet claim.
- Pre-share hygiene: `python3 scripts/pre_l2l_audit.py` (fail-closed privacy + packet checks).

---

## Proven locally (honest claims)

| Claim | Status |
|-------|--------|
| Peer public Drivechain SIGNET | Yes |
| Slot 6 free / activate without miner keys | Activation **blocked** without SIGNET miner ACKs |
| Private regtest: deposit → BMM → EVM head → restart conservation | Yes (see `evidence/l2l-ask-packet/`) |
| Perfect live parent-stream import without restart | Not claimed (stream lag / catch-up documented) |
| Production value / mainnet | **No** |

Proposal freeze for slot 6: [`manifests/sidechain-proposal-slot6-v1.json`](manifests/sidechain-proposal-slot6-v1.json).

---

## Crates

| Crate | Role |
|-------|------|
| `drivechain-reth` | Node binary (`evmdc-node`), BMM/private producer, Reth integration |
| `drivechain-controller` | Journal, deposits, reorg model, portal |
| `drivechain-adapter` | Stock enforcer gRPC (CUSF) |
| `drivechain-engine` | Execution / state transition helpers |
| `drivechain-rpc` | Drivechain JSON-RPC types/surfaces |
| `drivechain-types` | Shared types (wei scale, etc.) |
| `drivechain-reference` | Reference helpers |

---

## Relation to LayerTwo Labs EthSide

This project **adopts** the public network identity (slot 6, historical chain id, wei scale) described for [LayerTwo-Labs/ethereum-sidechain](https://github.com/LayerTwo-Labs/ethereum-sidechain) and **rejects** the geth treasury/deadbeef model and custom header mutations. See [`manifests/ethside-supersession-identity-v1.json`](manifests/ethside-supersession-identity-v1.json).

We are **not** claiming brand ownership of EthSide / ethereum-sidechain.

---

## License

Dual-licensed under **MIT OR Apache-2.0**. See [`LICENSE`](LICENSE), [`LICENSE-MIT`](LICENSE-MIT), [`LICENSE-APACHE`](LICENSE-APACHE).

Pinned Reth and other third-party code retain their own licenses (see `work/`).
