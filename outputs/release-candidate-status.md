# EVM Drivechain release-candidate status

The locally controllable implementation is now a functioning private release-candidate base, not
a production-authorized network. The assembled daemon uses pinned Reth 2.2.0, the stock enforcer
transport, local qualification chain ID 1337, sidechain slot 6, protocol version 1, metadata version
3, execution-witness version 2,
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
- The workspace passes 167 Rust tests with zero failures (two child-worker entrypoints are
  intentionally ignored), strict Clippy across all targets/features, project-owned formatting,
  Python contract/negative tests,
  Solidity 0.8.30 Prague portal tests, backup/restore checks and repeated source-closure checks.
- The complete stable Ethereum execution-spec fixture release v4.5.0 passes against pinned Reth
  2.2.0 across every discovered fork suite with zero fixture or harness failures; the retained log
  is `evidence/ethereum-eest-v4.5.0-rc-v4.txt` (SHA-256 `d514322b…90885`) and the upstream Reth
  lockfile remained byte-identical.
- Pinned ethers 6.17.0 and Hardhat 3.12.0 clients independently read chain ID 1337, canonical
  block/receipt/log, fee data, portal bytecode, historical genesis/imported nonce state and call
  traces after packaged-daemon restart. The npm dependency audit reports zero vulnerabilities.
- Exact upstream Safe 1.5.0 singleton and proxy-factory creation code executes through the packaged
  node, while proxy setup, ownership threshold, prevalidated signature execution, value transfer
  and nonce advancement pass against the same pinned contract release.
- The consensus journal rejects all 510 deterministic corruption cases covering every checksum
  nibble, every persisted truncation boundary, and trailing NUL/object data.
- The adapter rejects 619 canonical-length/truncation/framing/oversize cases. The monetary model
  rejects 976 independent raw-M6 bit mutations and preserves conservation through 108 replacement,
  outcome and repeated-terminal state-machine cases.
- A native libFuzzer/AddressSanitizer lane executed 9,467,779 coverage-guided withdrawal-policy
  inputs in 121 seconds with zero crashes, reaching 715 coverage edges and adding 70 units while
  checking exact fee/weight selection, M6 reconstruction, conservation and corruption rejection.
  The harness is now an explicit standalone workspace, so a containing checkout cannot silently
  replace its frozen lockfile or dependency graph.
- A rolling-upgrade rehearsal imports state with the preserved prior optimized binary and restarts
  the same volumes under the current binary without changing the canonical head or controller
  generation.
- Exact EIP-3085 wallet metadata is frozen for chain 1337 with loopback-only HTTP, WebSocket and
  explorer endpoints; its identity, denomination, portal and finality labels are machine-checked.
- The current offline locked optimized macOS arm64 daemon and byte-reproducible CycloneDX SBOM are
  checksummed under `evidence/artifacts` and `evidence/local-progress`; the exact release artifact
  also passes the packaged multi-process lifecycle.

## Gates that remain closed

1. The pinned stock enforcer still lacks convenient complete bundle-detail/replacement lookup and
   definitive bid-status lookup. These remain unsupported observability features, but are no longer
   consensus dependencies: canonical sidechain state supplies byte-exact bundle material and
   replacement lineage, while authenticated stock-enforcer lifecycle events and CTIP snapshots are
   joined by M6ID and verified against the complete successful parent transaction. The packaged
   success/failure/requeue/restart/reorg lifecycle now passes without wallet, log, or operator guesses.
   The pinned `BroadcastWithdrawalBundle` handler is enabled as a required capability: it validates
   and registers the blinded M6 for voting, exactly as exercised by the upstream enforcer's own
   submitted/expiry/success integration tests.
2. Private regtest now proves the complete withdrawal lifecycle with an exact corrected enforcer:
   registration, miner-vote success, full M6 transaction authentication, CTIP output zero, restart,
   disconnect and reconsider all preserve value and sequence. Three content-addressed upstream
   corrections are required: CTIP output indexing, canonical zero-input blinded-M6 decoding, and
   idempotent duplicate mempool delivery during reorg. They remain local patches pending upstream
   review, so production stays unauthorized even though the local end-to-end gate is closed.
3. The broad browser and physical hardware-wallet compatibility matrix is not complete because no
   MetaMask extension or hardware wallet is present on the qualification host. Exact wallet-add
   metadata and standard signing/RPC paths pass. A live Chrome injection probe and macOS USB
   inventory freeze this absence in `evidence/browser-wallet-probe-v1.json`; no account or signing
   request was attempted. The official
   execution-spec v4.5.0, standard raw-transaction/RPC, tracing, viem 2.55.11, web3.py 7.16.0,
   ethers 6.17.0, Hardhat 3.12.0, Safe 1.5.0, Foundry, historical-state and portal lanes have
   passed. Digest-pinned Blockscout indexed the same live packaged daemon and retained its exact
   canonical block and transaction after a backend restart; the daemon then passed its remaining
   restart and greater-work reorg/unwind checks. The retained evidence is
   `evidence/client-compatibility-live-v1.json`.
4. Independent operators remain an external gate even though deterministic mutation corpora,
   native coverage-guided fuzzing and the local competing-producer/verifier rehearsal pass.
5. Independent audits, a public bounty, two independent operators/producers, public testnet
   withdrawal demonstrations, the 30-day private soak and 90-day public soak are external elapsed
   gates.

`manifests/release-gates-v1.json` and its checker keep `production_authorized=false` until every
remaining gate has independently verifiable evidence.
