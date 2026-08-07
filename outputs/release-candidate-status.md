# EVM Drivechain release-candidate status

The locally controllable implementation is now a functioning private release-candidate base, not
a production-authorized network. The assembled daemon uses pinned Reth 2.2.0, the stock enforcer
transport, chain ID 325025, sidechain slot 250, protocol version 1, metadata/witness version 2,
safe parent depth 6, finalized application depth 100, and config version 3.

## Demonstrated locally

- Real Reth execution reproduces block, state and receipt roots for deposits, ordinary signed
  Ethereum transactions, portal withdrawals and settlement operations.
- Candidate bytes and sidecars are durable before BMM submission. Only the exact candidate hash
  committed by the authenticated canonical parent branch can become canonical.
- Restart, process-kill boundaries, deeper-work parent replacement and Reth/controller/sidecar
  unwind converge without duplicate mint, burn, settlement or reservation.
- Two competing packaged producers with disjoint durable volumes submit different candidates. An
  independent verifier queries the losing producer first but imports only the exact candidate
  committed by the authenticated parent BMM commitment, then reproduces it after restart.
- The packaged daemon exposes standard HTTP/WS Ethereum RPC plus read-only `drivechain_*` RPC,
  rejects public monetary/operator mutation methods, and keeps all endpoints loopback-only in the
  private release candidate.
- A distinct loopback Prometheus endpoint exports the frozen operational metric contract. Missing
  authenticated bundle-age data is `NaN`, not a fabricated value.
- The workspace passes 157 Rust tests with zero failures (two child-worker entrypoints are
  intentionally ignored), strict Clippy across all targets/features, project-owned formatting,
  Python contract/negative tests,
  Solidity 0.8.30 Prague portal tests, backup/restore checks and repeated source-closure checks.
- The complete stable Ethereum execution-spec fixture release v4.5.0 passes against pinned Reth
  2.2.0: 398 fixture files, zero harness failures, with the upstream Reth lockfile byte-identical
  before and after the offline locked run.
- Pinned ethers 6.17.0 and Hardhat 3.12.0 clients independently read chain ID 325025, canonical
  block/receipt/log, fee data, portal bytecode, historical genesis/imported nonce state and call
  traces after packaged-daemon restart. The npm dependency audit reports zero vulnerabilities.
- Exact upstream Safe 1.5.0 singleton and proxy-factory creation code executes through the packaged
  node, while proxy setup, ownership threshold, prevalidated signature execution, value transfer
  and nonce advancement pass against the same pinned contract release.
- Digest-pinned Blockscout 9.0.2 indexes chain 325025 historical/realtime blocks, an EIP-1559
  transaction and internal transaction, agrees with canonical RPC hashes, serves API v2 and
  preserves indexed state across backend restart.
- The consensus journal rejects all 510 deterministic corruption cases covering every checksum
  nibble, every persisted truncation boundary, and trailing NUL/object data.
- The adapter rejects 619 canonical-length/truncation/framing/oversize cases. The monetary model
  rejects 976 independent raw-M6 bit mutations and preserves conservation through 108 replacement,
  outcome and repeated-terminal state-machine cases.
- A native libFuzzer/AddressSanitizer lane executed 7,747,461 coverage-guided withdrawal-policy
  inputs in 121 seconds with zero crashes, reaching 709 coverage edges and a 228-input corpus while
  checking exact fee/weight selection, M6 reconstruction, conservation and corruption rejection.
- A rolling-upgrade rehearsal imports state with the preserved prior optimized binary and restarts
  the same volumes under the current binary without changing the canonical head or controller
  generation.
- Exact EIP-3085 wallet metadata is frozen for chain 325025 with loopback-only HTTP, WebSocket and
  explorer endpoints; its identity, denomination, portal and finality labels are machine-checked.
- The current offline locked optimized macOS arm64 daemon and byte-reproducible CycloneDX SBOM are
  checksummed under `evidence/artifacts` and `evidence/local-progress`; the exact release artifact
  also passes the packaged multi-process lifecycle.

## Gates that remain closed

1. The pinned stock enforcer still lacks authenticated complete bundle-detail/replacement lookup
   and definitive bid-status lookup. The daemon fails closed rather than guessing. This prevents a
   single packaged test from proving the entire broadcast-to-success/failure/requeue lifecycle.
2. The separately documented CTIP output-indexing defect remains an upstream enforcer issue. A
   byte-exact unapplied correction (`89903852…752d`) and machine-checked contract
   (`73bddb42…9824`) are frozen; the pinned tree remains byte-identical pending separate upstream
   authorization and review.
3. The broad browser and physical hardware-wallet compatibility matrix is not complete because no
   MetaMask extension or hardware wallet is present on the qualification host. Exact wallet-add
   metadata and standard signing/RPC paths pass. The official
   execution-spec v4.5.0, standard raw-transaction/RPC, tracing, ethers 6.17.0, Hardhat 3.12.0,
   Safe 1.5.0, Blockscout 9.0.2, Foundry, historical-state and portal lanes pass.
4. Independent operators remain an external gate even though deterministic mutation corpora,
   native coverage-guided fuzzing and the local competing-producer/verifier rehearsal pass.
5. Independent audits, a public bounty, two independent operators/producers, public testnet
   withdrawal demonstrations, the 30-day private soak and 90-day public soak are external elapsed
   gates.

`manifests/release-gates-v1.json` and its checker keep `production_authorized=false` until every
remaining gate has independently verifiable evidence.
