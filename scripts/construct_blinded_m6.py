#!/usr/bin/env python3
"""Construct the canonical blinded BIP300 M6 used by the stock enforcer."""

import argparse
import base64
import hashlib
import json
import struct


def compact_size(value: int) -> bytes:
    if value < 253:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", value)
    if value <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", value)
    return b"\xff" + struct.pack("<Q", value)


def txout(value: int, script: bytes) -> bytes:
    return struct.pack("<Q", value) + compact_size(len(script)) + script


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fee-sats", type=int, required=True)
    parser.add_argument("--payout-sats", type=int, required=True)
    parser.add_argument("--payout-script", required=True)
    args = parser.parse_args()
    if not 0 <= args.fee_sats <= 0xFFFFFFFFFFFFFFFF:
        parser.error("fee out of range")
    if not 1 <= args.payout_sats <= 0x7FFFFFFFFFFFFFFF:
        parser.error("payout out of range")
    payout_script = bytes.fromhex(args.payout_script)
    fee_script = b"\x6a\x08" + args.fee_sats.to_bytes(8, "big")
    raw = struct.pack("<I", 2) + b"\x00" + b"\x02"
    raw += txout(0, fee_script) + txout(args.payout_sats, payout_script)
    raw += struct.pack("<I", 0)
    txid = hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex()
    print(json.dumps({"raw_hex": raw.hex(), "transaction_base64": base64.b64encode(raw).decode(), "m6id": txid}, sort_keys=True))


if __name__ == "__main__":
    main()
