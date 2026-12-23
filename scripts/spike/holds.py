#!/usr/bin/env python3
"""How long the kernel holds its lock, and where. Throwaway, for #4521 and #4560.

    python3 scripts/spike/holds.py release 5
    python3 scripts/spike/holds.py checked 5

Runs every row and every test of line.rs by itself, so many times. Each "fails" on purpose, because the kernel stops
with its list of the longest holds. Nothing else should run on the machine.
"""
import collections, os, re, statistics, subprocess, sys

profile, runs = sys.argv[1], int(sys.argv[2])
env = dict(os.environ, HOLDPROF=profile)
seen, silent = collections.defaultdict(list), collections.Counter()


def cargo(suite, *args):
    command = ["cargo", "test", "-q", "--locked", "-p", "carrick-ladder", "--test", suite, "--", *args]
    done = subprocess.run(command, env=env, capture_output=True, text=True, errors="replace", timeout=900)
    return done.stdout + done.stderr


for suite in ("kernel", "line", "memory"):
    tests = [line[:-6] for line in cargo(suite, "--list").splitlines() if line.endswith(": test")]
    if not tests:
        sys.exit(f"no tests in {suite}: " + cargo(suite, "--list")[-2000:])
    for run in range(runs):
        for test in tests:
            said = cargo(suite, "--exact", test, "--nocapture")
            holds = {}
            for second, rest in re.findall(r'HOLDS (\d+);([^"(]*)', said.replace("\\n", " ")):
                for where, most, mean, n in re.findall(r"(\S+?:\d+) (\d+) (\d+) (\d+);", rest):
                    us = [int(ticks) * 1e6 / int(second) for ticks in (most, mean)]
                    holds[where] = max(holds.get(where, (0, 0, 0)), (*us, int(n)))
            if not holds:
                silent[f"{suite}::{test}"] += 1
            for where, hold in holds.items():
                seen[where, f"{suite}::{test}"].append(hold)

print(f"{profile}, {runs} runs. No list from: {', '.join(sorted(silent)) or 'nobody'}")
print(f"{'where':16} {'average':>10} {'longest':>10} {'in the worst run':>17} {'holds':>9}  the test with the longest average")
sites = collections.defaultdict(list)
for (where, test), holds in seen.items():
    if len(holds) * 2 > runs:
        longest = [hold[0] for hold in holds]
        mean = statistics.median(hold[1] for hold in holds)
        sites[where].append((mean, min(longest), max(longest), holds[0][2], test))
for where, rows in sorted(sites.items(), key=lambda site: -max(row[1] for row in site[1])):
    mean, _, _, n, test = max(rows)
    print(f"{where:16} {mean:8.2f}us {max(r[1] for r in rows):8.2f}us {max(r[2] for r in rows):15.2f}us {n:9}  {test}")
print("average: the middle one of the runs. longest: of the run where it was shortest, because the host may stop a CPU.")
