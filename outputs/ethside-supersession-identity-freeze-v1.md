# EthSide supersession — identity freeze

**Status:** frozen for campaign kickoff  
**Date:** 2026-08-07  
**Tree:** this workspace (Reth EVM Drivechain RC) supersedes `LayerTwo-Labs/ethereum-sidechain`

## Decision

We take over the **public identity** of the historical EthSide / ethereum-sidechain project, but keep **our architecture** (Reth + stock enforcer + system ops + fail-closed gates).

Machine-readable twin: `manifests/ethside-supersession-identity-v1.json`.

## Take from EthSide (canonical)

| Item | Value | Source |
|------|-------|--------|
| BIP300 sidechain slot | **6** | `drivechain/drivechain.go` `THIS_SIDECHAIN = 6` |
| EVM chain ID | **1337** (`0x539`) | `genesis.json` `chainId` |
| Wei per parent atomic | **10_000_000_000** | `Satoshi = 10^10` Wei — **already matches ours** |

## Keep from ours (superior; do not adopt EthSide)

| Item | Value |
|------|--------|
| Execution | Pinned Reth 2.2 + REVM, not geth 1.10 fork |
| Peg mint | No treasury private key; consensus-native deposits |
| Withdrawals | Portal `0x…0800`, not send-to-`deadbeef` treasury |
| Parent truth | Stock `bip300301_enforcer` gRPC, not CGO drivechain DB alone |
| Header | Standard Ethereum header + `extraData` drivechainRoot metadata v3 |
| Safety | `production_authorized: false`, SAFE_HALT, release gates |

## Explicitly reject from EthSide

- `TREASURY_PRIVATE_KEY = deadbeef…`
- `TREASURY_ACCOUNT = 0xc96aaa54…` as mint authority
- Genesis prefund of 21M “BTC” on treasury
- `PrevMainBlockHash` custom header field
- `eth_deposit` / `eth_withdraw` as consensus-critical wallet RPC

## Replace (our disposable testnet ids)

| Ours (discard) | EthSide (adopt) |
|----------------|-----------------|
| slot **250** | slot **6** |
| chain ID **325025** / `0x4f5a1` | chain ID **1337** / `0x539` |

Those were ad-hoc (“random”) disposable values, not ecosystem-canonical.

## Chain ID risk (accepted)

1337 is the universal Hardhat/Anvil/local chain id. EthSide used it in genesis. Adopting it maximizes **continuity / supersession**. Document in wallet add-chain metadata that this is **EthSide EVM Drivechain on eCash drynet/fork**, not local Hardhat. Do not silently change later without a hard fork + wallet migration.

## Genesis policy under supersession

- New genesis with `chainId: 1337`
- **No** deadbeef treasury balance
- Portal runtime at `0x0000000000000000000000000000000000000800` (ours)
- Prague-at-genesis (ours), not Berlin-only EthSide genesis
- Recompute and freeze genesis hash after identity retarget

## Parent / drynet policy

- Target: **public eCash drynet** (not private signet-only forever)
- Probe `GetSidechains` before activation: **slot 6 must be free or already ours**
- If slot 6 taken by incompatible definition, halt and escalate (do not invent slot 250 again)

## Success definition for “supersede EthSide”

1. Public drynet operators and wallets use **slot 6 + chain 1337** for the EVM Drivechain  
2. Binary is **our** `evmdc-node`, not `sidegeth`  
3. Deposits/BMM/EVM execution proven on drynet  
4. Written statement: EthSide geth prototype is **obsolete**; this tree is the successor  
