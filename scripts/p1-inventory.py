#!/usr/bin/env python3
"""P1's field census (#3368, spec revision 2 section 3).

Lists every production access to a zone record's owner wake state and
operation slot: `object.operation` (through its predicates and take or
restore), `handback`, `result`, `deadline`, `object.expired` and
`object.generation`. Multi-line aware; test functions (`#[test]`) and test
files are excluded.

Usage:
  scripts/p1-inventory.py --write scripts/p1-inventory.expected
  scripts/p1-inventory.py --check scripts/p1-inventory.expected

Sites are keyed by (field, file, function, access), so moving lines does
not churn the list. `--check` fails on any key missing from the expected
list: a new site needs a row in the spec's inventory first.
"""
import os, re, sys

ROOT = "crates"
FIELDS = {
    "operation_pred": re.compile(r"\.(has_object_operation|has_owned_operation|has_adapter_operation|installed_identity|object_operation_kind|object_wait_census)\s*\("),
    "operation_rw": re.compile(r"\.(take_object_operation|restore_object_operation|install_object_operation|replace_object_operation)\s*\("),
    "handback_store": re.compile(r"\.handback\s*\.\s*(store|swap|compare_exchange)\s*\(", re.S),
    "result_store": re.compile(r"\.result\s*\.\s*(store|swap)\s*\(", re.S),
    "deadline_store": re.compile(r"\.deadline\s*\.\s*(store|swap)\s*\(", re.S),
    "expired_rw": re.compile(r"\.expired\s*\.\s*(store|swap|fetch_or|fetch_and|load)\s*\(", re.S),
    "generation_rw": re.compile(r"object\s*\.\s*generation\s*\.\s*(store|swap|load|fetch_add)\s*\(", re.S),
}
FN = re.compile(r"^\s*(pub(\([^)]*\))?\s+)?(const\s+)?(unsafe\s+)?fn\s+([A-Za-z0-9_]+)", re.M)

def is_test_path(p):
    b = os.path.basename(p)
    return "/tests/" in p or b.endswith("_tests.rs") or "test_support" in p or "/tests" in p

if len(sys.argv) != 3 or sys.argv[1] not in ("--write", "--check"):
    print(__doc__)
    sys.exit(2)
rows = []
for dirpath, _, files in os.walk(ROOT):
    if "/target" in dirpath:
        continue
    for f in files:
        if not f.endswith(".rs"):
            continue
        p = os.path.join(dirpath, f)
        if is_test_path(p):
            continue
        s = open(p, errors="replace").read()
        # cut at first `#[cfg(test)]\nmod tests` style block
        cut = len(s)
        fns = []
        for mm in FN.finditer(s):
            pre = s[max(0, mm.start()-200):mm.start()]
            fns.append((mm.start(), mm.group(5) + ("[T]" if "#[test]" in pre.split("\n}")[-1] else "")))
        for field, rx in FIELDS.items():
            for mm in rx.finditer(s, 0, cut):
                line = s.count("\n", 0, mm.start()) + 1
                name = "?"
                for pos, n in fns:
                    if pos <= mm.start():
                        name = n
                    else:
                        break
                text = s.splitlines()[line - 1].strip()
                rows.append((field, p, line, name, mm.group(1)))
keys = sorted({(f, p, n, a) for f, p, _, n, a in rows})
if sys.argv[1] == "--write":
    with open(sys.argv[2], "w") as out:
        for k in keys:
            out.write("\t".join(k) + "\n")
    print(f"wrote {len(keys)} keys from {len(rows)} sites")
    sys.exit(0)
expected = {tuple(l.rstrip("\n").split("\t")) for l in open(sys.argv[2]) if l.strip()}
new = [k for k in keys if k not in expected]
gone = [k for k in expected if k not in set(keys)]
for k in new:
    lines = [str(l) for f, p, l, n, a in rows if (f, p, n, a) == k]
    print("NEW  " + "\t".join(k) + "\t:" + ",".join(lines))
for k in sorted(gone):
    print("GONE " + "\t".join(k))
print(f"INVENTORY {'FAIL' if new else 'PASS'}: {len(rows)} sites, {len(keys)} keys, {len(new)} new, {len(gone)} gone")
sys.exit(1 if new else 0)
