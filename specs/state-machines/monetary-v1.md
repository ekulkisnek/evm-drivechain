# Deposit and Withdrawal State Machine V1

## Deposit

States: `observed -> eligible -> applied`, with rollback returning to the exact
prior state.

- `observed`: authenticated parent event exists.
- `eligible`: event is at or below the block's frozen parent-event cutoff.
- `applied`: the canonical system batch credited the exact EVM recipient once.

Reject wrong slot, duplicate identifier or outpoint, sequence gaps, zero amount,
conversion overflow, or mismatch between committed metadata and system credit.

## Withdrawal request

States:

```text
requested -> bundled -> succeeded
                    \-> failed -> requeued
                    \-> expired -> requeued
                    \-> replaced -> bundled
```

The request locks the exact EVM value immediately. Its amount must be a nonzero
multiple of one parent atomic unit in wei, and its parent destination must parse
canonically for the manifest network. Requests cannot be administratively
edited or paid outside a deterministic bundle.

## Bundle

Eligible requests are ordered by `(request_evm_block_number, transaction_index,
log_index, request_id)`. The bundle takes the longest prefix satisfying frozen
count, weight, dust, and fee rules. The blinded ID and raw parent transaction
must be reproducible from the same state.

Only authenticated enforcer events change a submitted bundle's outcome:

- success permanently consumes its requests and locked value;
- failure or expiry requeues every request in original order;
- replacement maps the exact old request set to the authenticated successor;
- duplicate, overlapping, partial, or unknown outcomes invalidate processing.

## Accounting invariant

After every canonical EVM block:

```text
sum(applied deposits in parent atomic units)
- sum(successful withdrawals)
- sum(explicit parent withdrawal fees)
= liquid native supply
+ value locked by non-successful withdrawals
+ explicitly specified protocol-held value
```

All terms are integer parent atomic units for reconciliation. There is no
rounding account and no unexplained remainder.

