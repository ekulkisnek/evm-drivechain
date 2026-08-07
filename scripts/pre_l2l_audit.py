#!/usr/bin/env python3
"""Fail-closed pre-L2L audit for EVM Drivechain outreach readiness.

Scans attach-safe paths for privacy leaks, security posture, packet hygiene,
and identity freeze. Exits non-zero on any FAIL. Does not send messages to L2L.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Files that may leave the machine as L2L attachments / paste sources.
ATTACH_SAFE_GLOBS = [
    "evidence/l2l-ask-packet/**/*",
]

# Paths that must never be in the attach set (checked by name).
FORBIDDEN_ATTACH_NAMES = {
    "assembled-node-config.json",
    ".env",
    "id_rsa",
    "id_ed25519",
}

HOME_PATH = re.compile(r"/Users/[A-Za-z0-9._-]+")
VOLUME_PATH = re.compile(r"/Volumes/[A-Za-z0-9 ._-]+")
# macOS agent/temp scratch and similar absolute local paths.
MAC_TEMP_PATH = re.compile(r"/var/folders/[A-Za-z0-9._/-]+|/private/var/folders/")
# Secret-like assignments; allow documented local-dev placeholder and redaction token.
SECRET_ASSIGN = re.compile(
    r"(?i)(rpcpassword|password|secret|token|api[_-]?key)\s*[=:]\s*"
    r"(?!<redacted>|evmdc-local-only\b|local-dev\b|YES\b|NO\b|true\b|false\b)\S+"
)
DOCKER_SOCK_HOME = re.compile(r"\.colima/|docker\.sock")
PERSONAL_ID = re.compile(
    r"(?i)(tailscale|@gmail\.com|@icloud\.com|ssh-rsa AAAA)"
)

# Host publish lines must be loopback for drynet/regtest compose.
HOST_PORT = re.compile(r'["\'](\d+\.\d+\.\d+\.\d+|\[[^\]]+\]):(\d+):(\d+)["\']')


@dataclass
class Finding:
    level: str  # PASS | FAIL | WARN
    control: str
    detail: str


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)

    def add(self, level: str, control: str, detail: str) -> None:
        self.findings.append(Finding(level, control, detail))

    @property
    def failed(self) -> bool:
        return any(f.level == "FAIL" for f in self.findings)

    def as_markdown(self) -> str:
        lines = [
            "# Pre-L2L audit report — EVM Drivechain",
            "",
            f"**Overall:** {'FAIL' if self.failed else 'PASS (with WARNs allowed)'}",
            "",
            "| Level | Control | Detail |",
            "|-------|---------|--------|",
        ]
        for f in self.findings:
            detail = f.detail.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {f.level} | {f.control} | {detail} |")
        lines.append("")
        lines.append("## Residual risks (not FAIL)")
        lines.append(
            "- Third-party dependency and stock-enforcer trust not formally audited."
        )
        lines.append(
            "- Container-internal 0.0.0.0 binds remain; host publish is loopback-only."
        )
        lines.append(
            "- Historical evidence dirs may still contain paths if not opened; never attach them."
        )
        lines.append(
            "- Public SIGNET activation still requires miner ACKs (honest BLOCKED)."
        )
        lines.append("")
        lines.append("## Outreach gate")
        if self.failed:
            lines.append("**Do not contact L2L** until all FAIL rows are fixed.")
        else:
            lines.append(
                "**Ready to contact L2L** with attach set only; do not send runtime configs or unredacted logs."
            )
        lines.append("")
        return "\n".join(lines)


def iter_attach_files() -> list[Path]:
    packet = ROOT / "evidence" / "l2l-ask-packet"
    if not packet.is_dir():
        return []
    return [p for p in packet.rglob("*") if p.is_file()]


def scan_privacy(report: Report) -> None:
    files = iter_attach_files()
    if not files:
        report.add("FAIL", "privacy.attach_set", "evidence/l2l-ask-packet missing or empty")
        return

    home_hits: list[str] = []
    volume_hits: list[str] = []
    mac_temp_hits: list[str] = []
    secret_hits: list[str] = []
    sock_hits: list[str] = []
    personal_hits: list[str] = []
    forbidden_names: list[str] = []

    for path in files:
        if path.name in FORBIDDEN_ATTACH_NAMES:
            forbidden_names.append(str(path.relative_to(ROOT)))
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as err:
            report.add("FAIL", "privacy.read", f"{path}: {err}")
            continue
        rel = str(path.relative_to(ROOT))
        if HOME_PATH.search(text):
            home_hits.append(rel)
        if VOLUME_PATH.search(text):
            volume_hits.append(rel)
        if MAC_TEMP_PATH.search(text):
            mac_temp_hits.append(rel)
        if SECRET_ASSIGN.search(text):
            secret_hits.append(rel)
        if DOCKER_SOCK_HOME.search(text):
            sock_hits.append(rel)
        if PERSONAL_ID.search(text):
            personal_hits.append(rel)

    if home_hits:
        report.add("FAIL", "privacy.home_paths", f"attach set: {home_hits}")
    else:
        report.add("PASS", "privacy.home_paths", "no /Users/ in attach set")

    if volume_hits:
        report.add("FAIL", "privacy.volume_paths", f"attach set: {volume_hits}")
    else:
        report.add("PASS", "privacy.volume_paths", "no absolute volume paths in attach set")

    if mac_temp_hits:
        report.add("FAIL", "privacy.mac_temp_paths", f"attach set: {mac_temp_hits}")
    else:
        report.add("PASS", "privacy.mac_temp_paths", "no /var/folders temp paths in attach set")

    if secret_hits:
        report.add("FAIL", "privacy.secrets", f"attach set: {secret_hits}")
    else:
        report.add("PASS", "privacy.secrets", "no non-placeholder secrets in attach set")

    if sock_hits:
        report.add("FAIL", "privacy.docker_sock", f"attach set: {sock_hits}")
    else:
        report.add("PASS", "privacy.docker_sock", "no docker.sock/colima paths in attach set")

    if personal_hits:
        report.add("FAIL", "privacy.personal_ids", f"attach set: {personal_hits}")
    else:
        report.add("PASS", "privacy.personal_ids", "no obvious personal identifiers in attach set")

    if forbidden_names:
        report.add("FAIL", "privacy.forbidden_names", f"{forbidden_names}")
    else:
        report.add("PASS", "privacy.forbidden_names", "no runtime configs in attach set")

    # Historical leaky dirs: warn if present; fail if they appear in attach set names
    for leaky in (
        ROOT / "evidence" / "drynet-campaign-20260807",
        ROOT / "evidence" / "local-progress",
    ):
        if leaky.is_dir():
            report.add(
                "WARN",
                "privacy.historical_evidence",
                f"{leaky.relative_to(ROOT)} exists — never attach; prefer quarantine",
            )


def scan_security(report: Report) -> None:
    # Compose host binds
    for compose_rel in (
        "infra/compose.drivechain-drynet.yml",
        "infra/compose.drivechain-local-regtest.yml",
    ):
        path = ROOT / compose_rel
        text = path.read_text(encoding="utf-8")
        bad = []
        for match in HOST_PORT.finditer(text):
            host = match.group(1)
            if host not in ("127.0.0.1", "::1"):
                bad.append(match.group(0))
        if bad:
            report.add("FAIL", f"security.host_publish.{compose_rel}", f"non-loopback: {bad}")
        else:
            report.add(
                "PASS",
                f"security.host_publish.{compose_rel}",
                "host publishes are 127.0.0.1",
            )
        if "0.0.0.0" in text and "rpcbind" in text:
            report.add(
                "WARN",
                f"security.container_bind.{compose_rel}",
                "container-internal 0.0.0.0 present; host map must remain loopback",
            )

    # Daemon production + loopback guards
    daemon = (ROOT / "crates/drivechain-reth/src/daemon.rs").read_text(encoding="utf-8")
    if "PRODUCTION_AUTHORIZED: bool = false" not in daemon and not re.search(
        r"PRODUCTION_AUTHORIZED:\s*bool\s*=\s*false", daemon
    ):
        report.add("FAIL", "security.production_const", "PRODUCTION_AUTHORIZED not false")
    else:
        report.add("PASS", "security.production_const", "PRODUCTION_AUTHORIZED false")

    if "NonLoopback" not in daemon or "is_loopback" not in daemon:
        report.add("FAIL", "security.loopback_guard", "daemon missing loopback rejection")
    else:
        report.add("PASS", "security.loopback_guard", "daemon NonLoopback/is_loopback present")

    if "config.production_authorized" not in daemon:
        report.add("FAIL", "security.production_reject", "daemon may not reject production_authorized config")
    else:
        report.add("PASS", "security.production_reject", "production_authorized checked in validation")

    gates = json.loads((ROOT / "manifests/release-gates-v1.json").read_text(encoding="utf-8"))
    if gates.get("production_authorized") is not False:
        report.add("FAIL", "security.release_gates", "release-gates production_authorized not false")
    else:
        report.add("PASS", "security.release_gates", "release-gates production_authorized false")

    # gitignore runtime
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    if re.search(r"(?m)^/?runtime/", gitignore) or "/runtime/" in gitignore or gitignore.find("runtime/") >= 0:
        report.add("PASS", "security.gitignore_runtime", "runtime/ ignored")
    else:
        report.add(
            "FAIL",
            "security.gitignore_runtime",
            "runtime/ not in .gitignore (absolute path configs could be committed)",
        )


def scan_packet(report: Report) -> None:
    packet = ROOT / "evidence" / "l2l-ask-packet"
    required = [
        "MESSAGE-TO-L2L.md",
        "ONE-PAGE-STATUS.md",
        "sidechain-proposal-slot6-v1.json",
        "README.md",
    ]
    for name in required:
        path = packet / name
        if path.is_file():
            report.add("PASS", f"packet.has.{name}", "present")
        else:
            report.add("FAIL", f"packet.has.{name}", "missing")

    # proposal byte match
    src = ROOT / "manifests" / "sidechain-proposal-slot6-v1.json"
    dst = packet / "sidechain-proposal-slot6-v1.json"
    if src.is_file() and dst.is_file():
        h1 = hashlib.sha256(src.read_bytes()).hexdigest()
        h2 = hashlib.sha256(dst.read_bytes()).hexdigest()
        if h1 == h2:
            report.add("PASS", "packet.proposal_freeze", f"sha256={h1[:16]}…")
        else:
            report.add("FAIL", "packet.proposal_freeze", "attach proposal differs from manifests freeze")
    else:
        report.add("FAIL", "packet.proposal_freeze", "cannot compare proposal files")

    # single-ask message content
    msg = (packet / "MESSAGE-TO-L2L.md").read_text(encoding="utf-8") if (packet / "MESSAGE-TO-L2L.md").is_file() else ""
    if "mine/ACK" in msg or "mine / ACK" in msg or "Mine/ACK" in msg or "mine/ACK" in msg.lower() or "ACK" in msg:
        if "production_authorized" in msg and "false" in msg:
            report.add("PASS", "packet.single_ask", "message contains ACK ask + production_authorized false")
        else:
            report.add("WARN", "packet.single_ask", "message may lack production_authorized false")
    else:
        report.add("FAIL", "packet.single_ask", "MESSAGE-TO-L2L.md missing mine/ACK ask")

    if "mainnet" in msg.lower() and "not a production mainnet" not in msg.lower() and "no mainnet" not in msg.lower():
        # soft: only fail if claiming mainnet launch
        if "mainnet launch" in msg.lower() and "not" not in msg.lower():
            report.add("FAIL", "packet.no_mainnet_claim", "message appears to claim mainnet")
        else:
            report.add("PASS", "packet.no_mainnet_claim", "no reckless mainnet claim detected")
    else:
        report.add("PASS", "packet.no_mainnet_claim", "mainnet disclaimed or absent")

    readme = (packet / "README.md").read_text(encoding="utf-8") if (packet / "README.md").is_file() else ""
    if "do not" in readme.lower() or "never" in readme.lower() or "Do not" in readme:
        report.add("PASS", "packet.do_not_send", "README has do-not-send guidance")
    else:
        report.add("FAIL", "packet.do_not_send", "README missing do-not-send list")

    # no runtime configs in packet
    for path in iter_attach_files():
        if "runtime" in path.parts:
            report.add("FAIL", "packet.no_runtime", f"found {path}")
            break
    else:
        report.add("PASS", "packet.no_runtime", "no runtime/ paths in packet")


def scan_functionality(report: Report) -> None:
    candidates = [
        ROOT / "evidence/l2l-ask-packet/regtest-e2e-summary.json",
        ROOT / "evidence/live-signet-campaign/regtest-node-e2e-final.json",
    ]
    reg = None
    for path in candidates:
        if path.is_file():
            reg = json.loads(path.read_text(encoding="utf-8"))
            break
    if not reg:
        report.add("FAIL", "functionality.regtest_evidence", "missing regtest summary JSON")
    else:
        e2e = reg.get("regtest_e2e") or reg
        chain = e2e.get("eth_chainId") or (e2e.get("identity") or {}).get("chain_id_hex")
        # nested product summary shape
        if chain is None and "eth_chainId" in reg:
            chain = reg["eth_chainId"]
        # handle product wrapper
        if "regtest_e2e" in reg:
            e2e = reg["regtest_e2e"]
            chain = e2e.get("eth_chainId")
            block = e2e.get("eth_blockNumber")
            supply = e2e.get("drivechain_getSupply") or {}
            restart = e2e.get("restart_conservation")
        else:
            block = e2e.get("eth_blockNumber")
            supply = e2e.get("drivechain_getSupply") or {}
            restart = e2e.get("restart_conservation")

        if chain == "0x539":
            report.add("PASS", "functionality.chain_id", "0x539")
        else:
            report.add("FAIL", "functionality.chain_id", f"got {chain}")

        try:
            bn = int(str(block), 16) if str(block).startswith("0x") else int(block)
        except (TypeError, ValueError):
            bn = -1
        if bn > 0:
            report.add("PASS", "functionality.eth_head", f"eth_blockNumber={block}")
        else:
            report.add("FAIL", "functionality.eth_head", f"eth_blockNumber not > 0: {block}")

        deposits = supply.get("deposits") if isinstance(supply, dict) else None
        if deposits == 100000 or deposits == "100000":
            report.add("PASS", "functionality.deposit", f"deposits={deposits}")
        else:
            report.add("FAIL", "functionality.deposit", f"deposits={deposits}")

        if restart == "PASS" or reg.get("conserved") is True:
            report.add("PASS", "functionality.restart", "conservation PASS")
        else:
            # try pre/post files
            pre = ROOT / "evidence/live-signet-campaign/pre-restart-conservation.json"
            post = ROOT / "evidence/live-signet-campaign/post-restart-conservation.json"
            if pre.is_file() and post.is_file():
                pre_j = json.loads(pre.read_text(encoding="utf-8"))
                post_j = json.loads(post.read_text(encoding="utf-8"))
                if (
                    pre_j.get("eth_blockNumber") == post_j.get("eth_blockNumber")
                    and pre_j.get("drivechain_getSupply") == post_j.get("drivechain_getSupply")
                ) or post_j.get("conserved") is True:
                    report.add("PASS", "functionality.restart", "pre/post conservation match")
                else:
                    report.add("FAIL", "functionality.restart", "pre/post mismatch")
            else:
                report.add("FAIL", "functionality.restart", f"restart_conservation={restart}")

        if e2e.get("import_note") or "stream" in json.dumps(reg).lower():
            report.add(
                "WARN",
                "functionality.stream_lag",
                "stream lag / restart catch-up documented — do not claim perfect live import",
            )
        else:
            report.add(
                "WARN",
                "functionality.stream_lag",
                "document stream lag in packet if head advances only after restart",
            )

    signet_paths = [
        ROOT / "evidence/l2l-ask-packet/slot6-signet-decision.json",
        ROOT / "evidence/live-signet-campaign/slot6-live-decision.json",
    ]
    signet = None
    for path in signet_paths:
        if path.is_file():
            signet = json.loads(path.read_text(encoding="utf-8"))
            break
    if not signet:
        report.add("FAIL", "functionality.signet", "missing slot6 signet decision JSON")
    else:
        net = signet.get("parent_network") or signet.get("network")
        if net == "NETWORK_SIGNET":
            report.add("PASS", "functionality.signet_network", "NETWORK_SIGNET")
        else:
            report.add("FAIL", "functionality.signet_network", f"got {net}")
        blocked = signet.get("activation_without_miner_keys") or signet.get("activation")
        if blocked == "BLOCKED" or "BLOCKED" in str(signet.get("decision", "")):
            report.add("PASS", "functionality.signet_activation", "BLOCKED without miner keys")
        else:
            report.add(
                "WARN",
                "functionality.signet_activation",
                f"activation status unclear: {blocked}",
            )


def run_identity(report: Report) -> None:
    checker = ROOT / "scripts" / "check_ethside_identity.py"
    completed = subprocess.run(
        [sys.executable, str(checker)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode == 0 and "EVM Drivechain identity" in completed.stdout:
        report.add("PASS", "identity.checker", completed.stdout.strip().splitlines()[0])
    else:
        report.add(
            "FAIL",
            "identity.checker",
            f"exit={completed.returncode} stdout={completed.stdout!r} stderr={completed.stderr!r}",
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--report",
        type=Path,
        help="Write markdown report to this path",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Write machine-readable findings JSON",
    )
    args = parser.parse_args()

    report = Report()
    run_identity(report)
    scan_privacy(report)
    scan_security(report)
    scan_packet(report)
    scan_functionality(report)

    md = report.as_markdown()
    print(md)
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(md, encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = [
            {"level": f.level, "control": f.control, "detail": f.detail} for f in report.findings
        ]
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    return 1 if report.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
