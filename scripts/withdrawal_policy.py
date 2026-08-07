#!/usr/bin/env python3
"""Reference implementation of withdrawal fee/destination policy v1.

This module is deliberately dependency-free so independent implementations can
reproduce the consensus vectors without compiling the node.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable

WITHDRAWAL_REQUEST_DOMAIN = b"evmdc/withdrawal-request/v1\0"
MAX_PARENT_MONEY = 2_100_000_000_000_000
MAX_M6_PAYOUTS = 4_096


@dataclass(frozen=True)
class Destination:
    template: str
    dust_parent_atomic: int


class PolicyError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _canonical_hex(value: Any, length: int, field: str) -> bytes:
    if not isinstance(value, str) or len(value) != length * 2:
        raise PolicyError(f"invalid_{field}")
    if value != value.lower():
        raise PolicyError(f"invalid_{field}")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as error:
        raise PolicyError(f"invalid_{field}") from error
    if len(decoded) != length:
        raise PolicyError(f"invalid_{field}")
    return decoded


def _u64(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 2**64:
        raise PolicyError(f"invalid_{field}")
    return value


def _u32(value: Any, field: str) -> int:
    value = _u64(value, field)
    if value >= 2**32:
        raise PolicyError(f"invalid_{field}")
    return value


def parse_destination(script_hex: Any) -> tuple[bytes, Destination]:
    if not isinstance(script_hex, str) or script_hex != script_hex.lower():
        raise PolicyError("invalid_destination_encoding")
    try:
        script = bytes.fromhex(script_hex)
    except ValueError as error:
        raise PolicyError("invalid_destination_encoding") from error
    if len(script_hex) != len(script) * 2:
        raise PolicyError("invalid_destination_encoding")

    if (
        len(script) == 25
        and script[:3] == bytes.fromhex("76a914")
        and script[-2:] == bytes.fromhex("88ac")
    ):
        return script, Destination("p2pkh", 546)
    if len(script) == 23 and script[:2] == bytes.fromhex("a914") and script[-1:] == b"\x87":
        return script, Destination("p2sh", 540)
    if len(script) == 22 and script[:2] == bytes.fromhex("0014"):
        return script, Destination("p2wpkh_v0", 294)
    if len(script) == 34 and script[:2] == bytes.fromhex("0020"):
        return script, Destination("p2wsh_v0", 330)
    if len(script) == 34 and script[:2] == bytes.fromhex("5120"):
        return script, Destination("p2tr_v1", 330)
    raise PolicyError("invalid_destination_template")


def request_id(request: dict[str, Any]) -> bytes:
    evm_block_number = _u64(request.get("evm_block_number"), "evm_block_number")
    transaction_index = _u32(request.get("transaction_index"), "transaction_index")
    evm_tx_hash = _canonical_hex(request.get("evm_tx_hash"), 32, "evm_tx_hash")
    evm_log_index = _u32(request.get("evm_log_index"), "evm_log_index")
    requester = _canonical_hex(request.get("requester"), 20, "requester")
    script, _ = parse_destination(request.get("parent_destination"))
    if len(script) > 0xFFFF:
        raise PolicyError("destination_too_long")
    amount = _u64(request.get("parent_atomic_amount"), "parent_atomic_amount")
    maximum_fee = _u64(request.get("max_parent_fee"), "max_parent_fee")

    encoded = b"".join(
        (
            b"\x01",
            evm_block_number.to_bytes(8, "big"),
            transaction_index.to_bytes(4, "big"),
            evm_tx_hash,
            evm_log_index.to_bytes(4, "big"),
            requester,
            len(script).to_bytes(2, "big"),
            script,
            amount.to_bytes(8, "big"),
            maximum_fee.to_bytes(8, "big"),
        )
    )
    return hashlib.sha256(WITHDRAWAL_REQUEST_DOMAIN + encoded).digest()


def ordering_key(request: dict[str, Any]) -> tuple[int, int, int, bytes]:
    return (
        _u64(request.get("evm_block_number"), "evm_block_number"),
        _u32(request.get("transaction_index"), "transaction_index"),
        _u32(request.get("evm_log_index"), "evm_log_index"),
        request_id(request),
    )


def validate_request(request: dict[str, Any]) -> tuple[bytes, Destination]:
    script, destination = parse_destination(request.get("parent_destination"))
    amount = _u64(request.get("parent_atomic_amount"), "parent_atomic_amount")
    maximum_fee = _u64(request.get("max_parent_fee"), "max_parent_fee")
    if amount == 0 or amount > MAX_PARENT_MONEY:
        raise PolicyError("invalid_parent_amount")
    if maximum_fee >= amount:
        raise PolicyError("maximum_fee_not_below_amount")
    if amount - maximum_fee < destination.dust_parent_atomic:
        raise PolicyError("dust_after_maximum_fee")
    request_id(request)
    return script, destination


def allocate_bundle_fee(
    requests: list[dict[str, Any]], bundle_fee_parent_atomic: Any
) -> list[int]:
    if not requests:
        raise PolicyError("empty_bundle")
    if len(requests) > MAX_M6_PAYOUTS:
        raise PolicyError("too_many_requests")
    fee = _u64(bundle_fee_parent_atomic, "bundle_fee")
    if fee > MAX_PARENT_MONEY:
        raise PolicyError("invalid_bundle_fee")

    keys: list[tuple[int, int, int, bytes]] = []
    identifiers: set[bytes] = set()
    gross = 0
    maximum_fees: list[int] = []
    for request in requests:
        validate_request(request)
        identifier = request_id(request)
        if identifier in identifiers:
            raise PolicyError("duplicate_request")
        identifiers.add(identifier)
        keys.append(ordering_key(request))
        amount = _u64(request["parent_atomic_amount"], "parent_atomic_amount")
        gross += amount
        if gross > MAX_PARENT_MONEY:
            raise PolicyError("aggregate_parent_amount_overflow")
        maximum_fees.append(_u64(request["max_parent_fee"], "max_parent_fee"))
    if any(left >= right for left, right in zip(keys, keys[1:])):
        raise PolicyError("noncanonical_request_order")
    if fee > sum(maximum_fees):
        raise PolicyError("fee_capacity_exceeded")

    allocated = [0] * len(requests)
    remaining = fee
    while remaining:
        active = [index for index, cap in enumerate(maximum_fees) if allocated[index] < cap]
        if not active:
            raise PolicyError("fee_capacity_exceeded")
        quotient, remainder = divmod(remaining, len(active))
        if quotient == 0:
            for index in active[:remaining]:
                allocated[index] += 1
            remaining = 0
            break
        spent = 0
        for rank, index in enumerate(active):
            proposed = quotient + (1 if rank < remainder else 0)
            increment = min(proposed, maximum_fees[index] - allocated[index])
            allocated[index] += increment
            spent += increment
        if spent == 0:
            raise PolicyError("fee_capacity_exceeded")
        remaining -= spent

    if sum(allocated) != fee:
        raise PolicyError("fee_conservation_failure")
    for request, request_fee in zip(requests, allocated):
        _, destination = validate_request(request)
        amount = request["parent_atomic_amount"]
        if request_fee > request["max_parent_fee"]:
            raise PolicyError("maximum_fee_exceeded")
        if amount - request_fee < destination.dust_parent_atomic:
            raise PolicyError("dust_payout")
    return allocated


def _compact_size(value: int) -> bytes:
    if value <= 252:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xFFFF_FFFF:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def _output(value: int, script: bytes) -> bytes:
    return value.to_bytes(8, "little") + _compact_size(len(script)) + script


def construct_blinded_m6(
    requests: list[dict[str, Any]], bundle_fee_parent_atomic: Any
) -> dict[str, Any]:
    allocated = allocate_bundle_fee(requests, bundle_fee_parent_atomic)
    fee = _u64(bundle_fee_parent_atomic, "bundle_fee")
    fee_script = b"\x6a\x08" + fee.to_bytes(8, "big")
    payouts = [
        request["parent_atomic_amount"] - request_fee
        for request, request_fee in zip(requests, allocated)
    ]
    scripts = [parse_destination(request["parent_destination"])[0] for request in requests]
    raw = (
        (2).to_bytes(4, "little")
        + b"\x00"
        + _compact_size(len(requests) + 1)
        + _output(0, fee_script)
        + b"".join(_output(value, script) for value, script in zip(payouts, scripts))
        + (0).to_bytes(4, "little")
    )
    digest = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1]
    return {
        "request_ids": [request_id(request).hex() for request in requests],
        "allocated_fees": allocated,
        "payouts": payouts,
        "raw_blinded_m6": raw.hex(),
        "m6id": digest.hex(),
    }


def sum_checked(values: Iterable[int]) -> int:
    total = 0
    for value in values:
        total += value
        if total > MAX_PARENT_MONEY:
            raise PolicyError("aggregate_parent_amount_overflow")
    return total
