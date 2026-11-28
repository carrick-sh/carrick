"""Exercise the hosted workflow's population awk with synthetic Cargo logs."""

from pathlib import Path
import subprocess
import sys

import yaml


root = Path(__file__).resolve().parents[2]
path = Path(sys.argv[1]) if len(sys.argv) > 1 else root / ".github/workflows/x86-kvm-dispatch.yml"
workflow = yaml.safe_load(path.read_text())
steps = workflow["jobs"]["x86-kvm"]["steps"]
summary = next(step["run"] for step in steps if step.get("name") == "Summarize host and Cargo test population")
population = "population() {" + summary.split("population() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"

wrapper = "     Running `target/debug/carrick-xtask worktree-run -- cargo test`\n"
unit = "     Running unittests src/lib.rs (target/debug/deps/unit)\n"
integration = "     Running tests/example.rs (target/debug/deps/example)\n"
passed = "test example::round_trip ... ok\n"
one = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
zero = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\n"

cases = [
    ("wrapper in green log", wrapper + unit + zero + integration + passed + one, "", 0, "Test binaries started: 2"),
    ("unfinished binary", unit + passed + one + integration, "", 1, "did not report a result"),
    ("zero tests", unit + zero, "", 1, "Tests run (completed): 0"),
    ("filter with no match", integration + passed + one, "missing", 2, "No executed tests matched"),
    ("matching filter", integration + passed + one, "round_trip", 0, "Passed: 1"),
]

for name, log, test_filter, status, message in cases:
    result = subprocess.run(
        ["bash", "-c", population + 'SUITE=test-kvm FILTER="$1" population', "population", test_filter],
        input=log,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    print(f"{name} (status {result.returncode})\n{result.stdout}", end="")
    assert (result.returncode, message in result.stdout) == (status, True), name
