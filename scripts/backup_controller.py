#!/usr/bin/env python3
"""Create or verify a checksum-protected controller snapshot without mutation."""
import argparse, hashlib, json, shutil
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("mode", choices=("create", "verify"))
p.add_argument("source", type=Path)
p.add_argument("destination", type=Path)
a = p.parse_args()
checksum_path = a.destination.with_suffix(a.destination.suffix + ".sha256.json")
if a.mode == "create":
    if not a.source.is_file() or a.destination.exists() or checksum_path.exists():
        raise SystemExit("source must exist and destination must be new")
    a.destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(a.source, a.destination)
    digest = hashlib.sha256(a.destination.read_bytes()).hexdigest()
    checksum_path.write_text(json.dumps({"schema":"evmdc-backup-v1","sha256":digest,"bytes":a.destination.stat().st_size}, sort_keys=True)+"\n")
else:
    record = json.loads(checksum_path.read_text())
    digest = hashlib.sha256(a.destination.read_bytes()).hexdigest()
    if record != {"schema":"evmdc-backup-v1","sha256":digest,"bytes":a.destination.stat().st_size}:
        raise SystemExit("backup verification failed")
    print(digest)
