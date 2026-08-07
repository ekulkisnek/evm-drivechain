# EVM Drivechain — status for LayerTwo Labs (pre-ask)

**Product:** EVM Drivechain  
**Identity:** BIP300 slot **6**, EIP-155 chain ID **1337** (`0x539`)  
**production_authorized:** false · no mainnet value · no treasury key

## Public SIGNET (drynet peer)

- Status: **CONNECTED** (`NETWORK_SIGNET`), tip ~8587
- Slot 6: **FREE**
- Activation without signet miner keys: **BLOCKED**
- Compose: `infra/compose.drivechain-drynet.yml` (loopback RPC/gRPC only)
- Peer: `172.105.148.135:38333`

## Private regtest E2E (completed)

- Real `evmdc-node` + stock enforcer
- Deposit credited: **100000** sats (supply liquid matches)
- Chain ID `0x539`, EVM head `0x1`
- Real node BMM via `CreateBmmCriticalDataTransaction`
- Restart conservation: **PASS**

## Single ask

Please **mine / ACK our BIP300 sidechain proposal on public SIGNET for slot 6**, or tell us **how to get testnet miner access**.

We are ready to peer, submit the exact declaration in `sidechain-proposal-slot6-v1.json`, and coordinate a mine window.

## Not requesting

Parent consensus changes · production authorization · custody · brand ownership of ethereum-sidechain/EthSide.
