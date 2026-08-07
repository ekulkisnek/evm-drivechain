# Vendored upstream pins

This directory holds **pinned source** required to build the node. It is not a
full recursive clone of every upstream project.

| Path | Purpose |
|------|---------|
| `upstream-reth/` | Pinned Reth SDK tree used via path deps from `crates/drivechain-reth` |
| `upstream-proto/` | CUSF mainchain protobufs for `drivechain-adapter` tonic codegen |

Do **not** put local machine paths, wallets, or runtime data here.

The stock BIP300/301 **enforcer** is consumed as a **Docker image** (digest-pinned
in `infra/compose.*.yml`), not as a Rust path dependency in this workspace.
