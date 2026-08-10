#!/usr/bin/env python3
"""Validate Blockscout indexing against the isolated chain-1337 RPC."""

import json
import os
import sys
import urllib.request


API = os.environ.get("EVMDC_BLOCKSCOUT_API", "http://127.0.0.1:14000/api/v2")
RPC = os.environ.get("EVMDC_RPC_URL", "http://127.0.0.1:18545")
EXPECTED_CHAIN_ID = int(os.environ.get("EVMDC_CHAIN_ID", "1337"))
EXPECTED_BLOCK = int(os.environ.get("EVMDC_EXPECTED_BLOCK", "13"))
EXPECTED_TRANSACTION = os.environ.get(
    "EVMDC_TRANSACTION_HASH",
    "0xc24c64b91a627dbc4c09c9fc1de0878dae39f3c93b5cadfc0ba6148b5ee349a7",
)
MINIMUM_INDEXED_BLOCKS = int(os.environ.get("EVMDC_MINIMUM_INDEXED_BLOCKS", "21"))


def get(path: str):
    with urllib.request.urlopen(f"{API}{path}", timeout=5) as response:
        return json.load(response)


def rpc(method: str, params: list):
    request = urllib.request.Request(
        RPC,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"content-type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        payload = json.load(response)
    if "error" in payload:
        raise RuntimeError(payload["error"])
    return payload["result"]


def main() -> None:
    phase = sys.argv[1] if len(sys.argv) > 1 else "initial"
    chain_id = int(rpc("eth_chainId", []), 16)
    if chain_id != EXPECTED_CHAIN_ID:
        raise RuntimeError(f"wrong chain ID {chain_id}")
    canonical = rpc("eth_getBlockByNumber", [hex(EXPECTED_BLOCK), True])
    indexed = get(f"/blocks/{EXPECTED_BLOCK}")
    transactions = get(f"/blocks/{EXPECTED_BLOCK}/transactions")["items"]
    stats = get("/stats")
    if canonical["hash"].lower() != indexed["hash"].lower():
        raise RuntimeError("indexed block hash disagrees with canonical RPC")
    if indexed["transactions_count"] != 1 or len(transactions) != 1:
        raise RuntimeError("indexed transaction cardinality mismatch")
    if transactions[0]["hash"].lower() != EXPECTED_TRANSACTION:
        raise RuntimeError("indexed transaction hash mismatch")
    if canonical["transactions"][0]["hash"].lower() != EXPECTED_TRANSACTION:
        raise RuntimeError("canonical transaction hash mismatch")
    if (
        int(stats["total_blocks"]) < MINIMUM_INDEXED_BLOCKS
        or int(stats["total_transactions"]) < 1
    ):
        raise RuntimeError("bounded historical range not indexed")
    print(
        json.dumps(
            {
                "status": "PASS",
                "phase": phase,
                "chain_id": chain_id,
                "block": EXPECTED_BLOCK,
                "block_hash": indexed["hash"],
                "transaction_hash": EXPECTED_TRANSACTION,
                "indexed_blocks": int(stats["total_blocks"]),
                "indexed_transactions": int(stats["total_transactions"]),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
