#!/usr/bin/env python3
"""Fail closed unless every production release gate has evidence and passed."""

import hashlib
import json
import sys
from pathlib import Path


def main() -> int:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "manifests/release-gates-v1.json")
    path = path.resolve()
    repository_root = path.parent.parent
    data = json.loads(path.read_text(encoding="utf-8"))
    if set(data) != {"schema", "production_authorized", "gates"}:
        print("release gates rejected: unexpected top-level fields", file=sys.stderr)
        return 2
    if data.get("schema") != "evm-drivechain-release-gates-v1":
        print("release gates rejected: unsupported schema", file=sys.stderr)
        return 2
    if not isinstance(data.get("production_authorized"), bool):
        print("release gates rejected: production_authorized must be boolean", file=sys.stderr)
        return 2
    gates = data.get("gates")
    if not isinstance(gates, dict) or not gates:
        print("release gates rejected: missing gates", file=sys.stderr)
        return 2
    invalid = [name for name, gate in gates.items() if set(gate) != {"passed", "evidence"} or not isinstance(gate["passed"], bool) or not gate["evidence"]]
    if invalid:
        print(f"release gates rejected: malformed {', '.join(invalid)}", file=sys.stderr)
        return 2
    for name, gate in gates.items():
        if not gate["passed"]:
            continue
        evidence = gate["evidence"]
        if not isinstance(evidence, dict) or set(evidence) != {"path", "sha256", "verification"}:
            print(f"release gates rejected: passed gate {name} lacks machine evidence", file=sys.stderr)
            return 2
        artifact = repository_root / evidence["path"]
        if not artifact.is_file():
            print(f"release gates rejected: evidence missing for {name}", file=sys.stderr)
            return 2
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        if digest != evidence["sha256"] or not isinstance(evidence["verification"], str) or not evidence["verification"]:
            print(f"release gates rejected: evidence mismatch for {name}", file=sys.stderr)
            return 2
    pending = [name for name, gate in gates.items() if not gate["passed"]]
    if pending or not data.get("production_authorized", False):
        print(json.dumps({"production_ready": False, "pending": pending}, sort_keys=True))
        return 1
    print(json.dumps({"production_ready": True, "pending": []}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
