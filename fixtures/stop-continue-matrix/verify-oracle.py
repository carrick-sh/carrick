#!/usr/bin/env python3
"""Validate source hashes for committed stop/continue matrix oracle outputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC_DIR = ROOT / "src"
ORACLE_ROOT = ROOT / "oracle"


def header_digest_inputs() -> list[tuple[str, bytes]]:
    headers = sorted(SRC_DIR.glob("*.h"), key=lambda p: p.name)
    return [(p.name, p.read_bytes()) for p in headers]


def compute_hashes() -> dict[str, str]:
    headers = header_digest_inputs()
    out: dict[str, str] = {}
    for src in sorted(SRC_DIR.glob("*.c"), key=lambda p: p.name):
        h = hashlib.sha256()
        for hname, hbytes in headers:
            h.update(hname.encode("utf-8"))
            h.update(b"\0")
            h.update(hbytes)
            h.update(b"\0")
        h.update(src.name.encode("utf-8"))
        h.update(b"\0")
        h.update(src.read_bytes())
        out[src.stem] = h.hexdigest()
    return out


def verify_lane(lane: str, check_binaries: Path | None = None) -> int:
    lane_dir = ORACLE_ROOT / lane
    if not lane_dir.is_dir():
        print(f"error: oracle lane dir missing: {lane_dir}", file=sys.stderr)
        return 1
    prov_path = lane_dir / "PROVENANCE.json"
    if not prov_path.is_file():
        print(f"error: missing {prov_path}", file=sys.stderr)
        return 1
    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    if prov.get("hash_scheme") != "sha256-sorted-headers-and-source-v1":
        print(f"error: unexpected hash_scheme in {prov_path}", file=sys.stderr)
        return 1
    if prov.get("binary_hash_scheme") != "sha256-elf-v1":
        print(f"error: missing or unexpected binary_hash_scheme in {prov_path}", file=sys.stderr)
        return 1
    bin_hashes = prov.get("binary_sha256")
    if not isinstance(bin_hashes, dict):
        print(f"error: missing binary_sha256 map in {prov_path}", file=sys.stderr)
        return 1

    hashes = compute_hashes()
    missing = []
    stale = []
    extra = []
    unproven = []
    bin_bad = []

    for name, expected in sorted(hashes.items()):
        p = lane_dir / name
        if not p.is_file():
            missing.append(name)
            continue
        raw = p.read_text(encoding="utf-8")
        if "\n" not in raw:
            stale.append(f"{name} (no header separator)")
            continue
        actual, body = raw.split("\n", 1)
        if actual != expected:
            stale.append(f"{name} (have {actual[:12]}, want {expected[:12]})")
        if "blocked_ok=1" not in body.splitlines():
            unproven.append(name)
        bh = bin_hashes.get(name)
        if not isinstance(bh, str) or len(bh) != 64 or any(c not in "0123456789abcdef" for c in bh):
            bin_bad.append(f"{name} (missing/invalid binary_sha256)")
        elif check_binaries is not None:
            bp = check_binaries / name
            if not bp.is_file():
                bin_bad.append(f"{name} (binary missing in {check_binaries})")
            else:
                got_bh = hashlib.sha256(bp.read_bytes()).hexdigest()
                if got_bh != bh:
                    bin_bad.append(f"{name} (have {got_bh[:12]}, want {bh[:12]})")

    for name in sorted(bin_hashes):
        if name not in hashes:
            bin_bad.append(f"{name} (unexpected binary_sha256 entry)")

    for entry in sorted(lane_dir.iterdir()):
        if not entry.is_file() or entry.name == "PROVENANCE.json":
            continue
        if entry.name not in hashes:
            extra.append(entry.name)

    if missing or stale or extra or unproven or bin_bad:
        if missing:
            print(f"error: missing oracle outputs: {missing}", file=sys.stderr)
        if stale:
            print(f"error: stale oracle outputs: {stale}", file=sys.stderr)
        if extra:
            print(f"error: unexpected oracle outputs: {extra}", file=sys.stderr)
        if unproven:
            print(f"error: oracle outputs missing blocked_ok=1: {unproven}", file=sys.stderr)
        if bin_bad:
            print(f"error: binary provenance mismatch: {bin_bad}", file=sys.stderr)
        return 1

    print(
        f"stop-continue-matrix oracle {lane}: {len(hashes)} rows validated "
        f"(provisional={prov.get('provisional')})"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lane", default="amd64-docker-provisional")
    parser.add_argument("--print-hashes", action="store_true")
    parser.add_argument("--check-binaries", type=Path, default=None)
    args = parser.parse_args()
    if args.print_hashes:
        print(json.dumps(compute_hashes(), sort_keys=True))
        return 0
    return verify_lane(args.lane, args.check_binaries)


if __name__ == "__main__":
    raise SystemExit(main())
