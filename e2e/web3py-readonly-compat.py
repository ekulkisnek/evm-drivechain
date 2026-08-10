#!/usr/bin/env python3
"""Read-only web3.py compatibility against the private packaged daemon."""

import json
import sys

from web3 import Web3, __version__ as web3_version


rpc_url, expected_chain_id, transaction_hash, portal_address = sys.argv[1:]
client = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 10}))
if client.eth.chain_id != int(expected_chain_id):
    raise RuntimeError(f"wrong chain ID {client.eth.chain_id}")
if client.eth.block_number != 1:
    raise RuntimeError(f"wrong canonical block {client.eth.block_number}")
receipt = client.eth.get_transaction_receipt(transaction_hash)
if receipt["status"] != 1 or receipt["blockNumber"] != 1:
    raise RuntimeError("receipt mismatch")
logs = client.eth.get_logs({"address": Web3.to_checksum_address(portal_address), "fromBlock": 1, "toBlock": "latest"})
log_transaction_hash = Web3.to_hex(logs[0]["transactionHash"]) if logs else None
if len(logs) != 1 or log_transaction_hash.lower() != transaction_hash.lower():
    raise RuntimeError("portal log mismatch")
fee_history = client.provider.make_request("eth_feeHistory", ["0x1", "latest", [50]])["result"]
if len(fee_history["baseFeePerGas"]) != 2:
    raise RuntimeError("fee history mismatch")
proof = client.provider.make_request("eth_getProof", [portal_address, [], "latest"])["result"]
if proof["address"].lower() != portal_address.lower():
    raise RuntimeError("proof mismatch")
trace = client.provider.make_request("debug_traceTransaction", [transaction_hash, {"tracer": "callTracer"}])["result"]
if trace["type"] != "CALL":
    raise RuntimeError("trace mismatch")
print(json.dumps({"status": "PASS", "client": "web3.py", "version": web3_version, "chain_id": client.eth.chain_id, "block": client.eth.block_number, "transaction_hash": transaction_hash}, sort_keys=True))
