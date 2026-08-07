# Operator runbook — EVM Drivechain (slot 6 / chain 1337)

**Product name:** EVM Drivechain  
**Production authorized:** false  
**Identity:** BIP300 slot **6**, EIP-155 chain ID **1337** (`0x539`), wei/sat **1e10**, portal `0x…0800`  
**No treasury private key.**

## Privacy / security defaults

- All host port publishes are **127.0.0.1** only (parent RPC, enforcer gRPC, EVM RPC/metrics).
- Set runtime data via env (never commit machine-specific absolute paths):

```bash
export EVMD_RUNTIME_ROOT=./runtime/evmdc-signet          # public SIGNET peer stack
export EVMD_LOCAL_RUNTIME_ROOT=./runtime/evmdc-regtest   # local mineable E2E
export EVMD_PARENT_RPC_USER=evmdc
export EVMD_PARENT_RPC_PASSWORD=evmdc-local-only         # local-dev placeholder only
export EVMD_ENFORCER_GRPC_ADDR=127.0.0.1:51051           # or :61051 for regtest compose
```

- Redact logs: `python3 scripts/redact_evidence.py infile outfile`

## A) Public L2L SIGNET (connectivity)

```bash
# Docker daemon required (e.g. colima start)
mkdir -p "$EVMD_RUNTIME_ROOT"/{parent,enforcer,node}
docker compose -f infra/compose.drivechain-drynet.yml up -d

# Expect NETWORK_SIGNET, tip near explorer height
sh scripts/grpc_call.sh ValidatorService/GetChainInfo '{}'
sh scripts/grpc_call.sh ValidatorService/GetSidechains '{}'
```

Public peer: `addnode=172.105.148.135:38333` (from drivechain.info/dev.txt).  
Faucet UI: https://node.signet.drivechain.info  

**Slot 6** was free on live SIGNET at last probe. Activation on **public** SIGNET is blocked without L2L signet miner keys and uses `BlockProducerService/CreateSidechainProposal` (not WalletService).

## B) Local regtest E2E (deposit + BMM on slot 6)

```bash
mkdir -p "$EVMD_LOCAL_RUNTIME_ROOT"/{parent,enforcer}
docker compose -f infra/compose.drivechain-local-regtest.yml up -d
export EVMD_ENFORCER_GRPC_ADDR=127.0.0.1:61051
export EVMD_CONFIRM_DISPOSABLE_SLOT6=YES
export EVMD_LIVE_SIGNET=1   # port-only preflight skip for non-testnet compose

# Activate ethside-evmdc-v1 on slot 6 (BlockProducerService + GenerateBlocks)
sh scripts/activate_slot6.sh

# After coinbase maturity (~100 blocks), deposit + BMM via stock enforcer
# (see evidence/live-signet-campaign/regtest-*.log for a proven run)
```

## C) EVM node

```bash
# Build (set PROTOC_INCLUDE to your protoc include dir)
cargo build -p drivechain-reth --release --bin evmdc-node
# Configure manifests/assembled-node-*.json: network, bootstrap tip, volumes under $EVMD_*_RUNTIME_ROOT
export EVMD_PARENT_RPC_USER=evmdc
export EVMD_PARENT_RPC_PASSWORD=evmdc-local-only
./target/release/evmdc-node manifests/assembled-node-drynet-v1.json
```

Wallet add-chain: `manifests/wallet-network-v1.json` (`0x539`, loopback RPC).

## Checks

```bash
python3 scripts/check_ethside_identity.py   # must PASS
python3 scripts/check_release_gates.py      # expected fail until all gates have evidence
```

## Honest limits

- `production_authorized` stays **false** until release gates pass.
- Public SIGNET: connectivity proven; slot activation needs miner policy.
- Full withdrawal lifecycle may fail closed without stock enforcer bundle-detail APIs.


## L2L pre-ask packet

Before contacting LayerTwo Labs, complete the freeze and evidence pack under `evidence/l2l-ask-packet/`.

```bash
python3 scripts/check_ethside_identity.py   # must PASS (EVM Drivechain, slot 6, 1337)
# Review evidence/l2l-ask-packet/ONE-PAGE-STATUS.md and MESSAGE-TO-L2L.md
# Single ask: mine/ACK slot-6 proposal on public SIGNET, or how to get miner access
```

Public SIGNET activation remains **BLOCKED** without miner keys. Regtest E2E is the completed private proof.


## BitWindow (optional UI)

LayerTwo Labs **BitWindow** “Propose Sidechain” is a GUI over the same stock enforcer
`CreateSidechainProposal` path (slot, title, description, hash_id_1/2). It is not a
different consensus mechanism. Public SIGNET still needs miner ACKs after propose.


## Pre-L2L audit

```bash
python3 scripts/pre_l2l_audit.py
# must exit 0; attach only evidence/l2l-ask-packet files listed in its README
```
