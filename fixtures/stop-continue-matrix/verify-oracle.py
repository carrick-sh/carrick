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


def verify_lane(lane: str) -> int:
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

    hashes = compute_hashes()
    missing = []
    stale = []
    extra = []

    for name, expected in sorted(hashes.items()):
        p = lane_dir / name
        if not p.is_file():
            missing.append(name)
            continue
        raw = p.read_text(encoding="utf-8")
        if "\n" not in raw:
            stale.append(f"{name} (no header separator)")
            continue
        actual, _body = raw.split("\n", 1)
        if actual != expected:
            stale.append(f"{name} (have {actual[:12]}, want {expected[:12]})")

    for entry in sorted(lane_dir.iterdir()):
        if not entry.is_file() or entry.name == "PROVENANCE.json":
            continue
        if entry.name not in hashes:
            extra.append(entry.name)

    if missing or stale or extra:
        if missing:
            print(f"error: missing oracle outputs: {missing}", file=sys.stderr)
        if stale:
            print(f"error: stale oracle outputs: {stale}", file=sys.stderr)
        if extra:
            print(f"error: unexpected oracle outputs: {extra}", file=sys.stderr)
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
    args = parser.parse_args()
    if args.print_hashes:
        print(json.dumps(compute_hashes(), sort_keys=True))
        return 0
    return verify_lane(args.lane)


if __name__ == "__main__":
    raise SystemExit(main())
