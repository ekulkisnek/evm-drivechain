# Security policy

## Production status

**`production_authorized` is false.** This software is not authorized for
mainnet value or production custody. Do not deposit real funds.

## Reporting

If you discover a vulnerability in this repository, please open a **private**
security advisory on GitHub (or contact the maintainers through a private
channel) rather than filing a public issue with exploit details.

## Operator defaults

- Bind public RPC / gRPC only on loopback unless you fully understand the risk.
- Never commit `runtime/`, `.env`, wallets, mnemonics, or unredacted logs.
- Treat compose RPC passwords as **local-dev placeholders**, not production secrets.
