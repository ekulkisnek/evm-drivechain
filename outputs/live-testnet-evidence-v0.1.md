# EVM Drivechain v0.1 — Live Testnet Evidence

Date: 2026-07-21

This is a disposable private signet testnet. It is not production-authorized.

## Frozen identifiers

- BIP300 sidechain slot: `250` (the field is an unsigned byte; `325025` cannot be a slot)
- EVM EIP-155 chain ID: `325025`
- EVM genesis: `136e6343df77ffb303d8a0fd2d68546b8b808af22c38681bbb16a42bad3757f1`
- Parent genesis: `00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6`

## Verified live

- The pinned LayerTwo Labs patched parent, enforcer, and Reth v1.10.0 run together.
- Slot 250 proposal activated at parent height 8 after six votes.
- Reth exposes normal HTTP and WebSocket Ethereum APIs with Prague active from genesis.
- A standard EIP-1559 transfer executed successfully on chain 325025.
- An actual Reth block hash was committed through BIP301 BMM and recovered byte-for-byte from the enforcer's block data.
- A 100,000-satoshi deposit was created by the enforcer wallet and confirmed. The chain was rebuilt after the disposable runtime lost its first parent volume; the reproducible current transaction is `28503a5038998984dca946d1fc8751d4f9c489a0a823bf4f0480a96e50422ffe` in parent block 109.
- The enforcer emitted deposit sequence 0 and the intended 20-byte EVM recipient.
- The controller state model rejects duplicate deposits and non-tip disconnects and passes restart, disconnect, and replacement-block tests.
- Full container recreation preserved the parent tip, deposit history and Reth database.
- Solidity 0.8.30 targeting Prague compiled and deployed through Foundry; typed transactions, state calls, logs, gas estimation, fee history, call tracing, HTTP and WebSocket RPC passed.
- A second deposit of 123,456 sats confirmed with canonical sequence 1.
- A fresh post-restart BMM request committed the exact live Reth block hash.
- Our byte-exact blinded M6 construction was accepted by the unmodified enforcer. Two independent live bundles progressed through submission and five-vote success to real signet payout.
- The latest checked withdrawal paid 25,000 sats, charged exactly 1,000 sats, reduced CTIP from 172,456 to 146,456 sats, and advanced sequence 2 to 3.
- Invalidating its parent block reversed CTIP to sequence 2/value 172,456; reconsidering the same block restored sequence 3/value 146,456.
- The withdrawal portal ABI locks exactly representable amounts and rejects rounding, empty destinations and fees greater than or equal to the payout.

## Deliberately not claimed

The stock Reth dev node does not yet execute deposits as consensus-native balance changes. Doing that correctly requires a maintained Reth execution extension or engine payload builder that commits the parent-event root and applies privileged system transitions. An externally signed “mint” would only demonstrate administration, not trust-minimized consensus, so v0.1 does not use one.

Live BIP300 bundle construction, voting, payout and parent reorganization now work. The remaining critical gap is connecting the EVM withdrawal escrow/burn/refund state to those authenticated outcomes inside a custom Reth execution backend. Production readiness therefore remains a no-go.

## Production go/no-go

Current decision: **NO-GO for public value; GO for continued protocol-correct devnet implementation.**

The production gate requires: consensus-native deposit minting; consensus-native withdrawal escrow/burn/refund; deterministic Engine API integration; full parent and sidechain reorg replay; bundle construction and lifecycle tests; execution-spec/RPC suites; independent implementations or review; audits; monitoring; and public-testnet soak time.

The observed runtime-volume reset also makes backup/restore and abrupt-host-restart testing an explicit gate.
