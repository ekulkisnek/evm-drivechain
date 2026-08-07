# L2L ask packet — EVM Drivechain

Attach-safe status packet for coordinating **public SIGNET slot 6** activation
(with LayerTwo Labs or another signet miner). Not a production launch package.

## Attach / paste

| File | Purpose |
|------|---------|
| `MESSAGE-TO-L2L.md` | Copy-paste ask |
| `ONE-PAGE-STATUS.md` | Redacted status |
| `sidechain-proposal-slot6-v1.json` | Exact declaration (must match `manifests/`) |

Optional if requested: `slot6-signet-decision.json`, `regtest-e2e-summary.json`.

## Do not send

- Anything under `runtime/`
- Unredacted logs, private keys, real RPC passwords, `.env`
- Absolute home/volume paths, Docker engine socket paths
- Zipping the entire repository

## Pre-send checks

```bash
python3 scripts/check_ethside_identity.py
python3 scripts/pre_l2l_audit.py
```
