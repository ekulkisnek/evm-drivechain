#!/usr/bin/env python3
"""Redact personal paths, usernames, and secret-like tokens from evidence text."""

from __future__ import annotations

import re
import sys
from pathlib import Path


def redact(text: str) -> str:
    text = re.sub(r"/Users/[A-Za-z0-9._-]+", "<HOME>", text)
    text = re.sub(r"/Volumes/[A-Za-z0-9 ._-]+", "<VOLUME>", text)
    text = re.sub(r"(?m)^(?:/private)?/var/folders/[^\s]+", "<SCRATCH>", text)
    # common secret-ish key=value
    text = re.sub(
        r"(?i)(rpcpassword|password|secret|token|api[_-]?key)\s*[=:]\s*\S+",
        r"\1=<redacted>",
        text,
    )
    # docker sock paths already covered by HOME
    text = re.sub(r"unix://<HOME>/[^\s]+", "unix://<HOME>/…/docker.sock", text)
    return text


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: redact_evidence.py <infile> [outfile]", file=sys.stderr)
        return 2
    src = Path(sys.argv[1])
    dst = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    out = redact(src.read_text(encoding="utf-8", errors="replace"))
    if dst is None:
        sys.stdout.write(out)
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(out, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
